//! TLS and mutual TLS for Bolt (security milestone §4.1).
//!
//! # Policy, not knobs
//!
//! TLS 1.3 is preferred and TLS 1.2 accepted, with rustls's default suites and
//! nothing older; `min_version = "1.3"` drops 1.2. No setting exposes a cipher
//! list, because a knob that can only make things worse is not a feature. The
//! crypto provider is `ring` — the same backend as `engram-crypto`, so one
//! provider swap changes both.
//!
//! Client certificates are verified against the configured authorities —
//! `client_ca`, and the administrative ones of `admin_client_ca` — checked
//! against configured revocation lists, and required, optional or not asked
//! for. A list past its nextUpdate decides nothing, so a certificate only it
//! could decide is refused (remediation plan L1). A verified certificate
//! crosses into the sans-io Bolt layer as DATA — [`engram_bolt::PeerCert`]:
//! its subject, its SAN URIs (a SPIFFE ID among them), its key's SHA-256,
//! the authority its chain verified to — the one nearest its leaf — with
//! whether that one is administrative, when its chain stops being valid, and
//! what a revocation list names each certificate of that chain by — never
//! as a TLS object.
//!
//! **SNI selects nothing.** It is unauthenticated cleartext chosen by the
//! client; letting it pick a tenant would recreate the self-asserted
//! coordinate this milestone exists to remove.
//!
//! # One connection, two threads, one TLS state
//!
//! A plaintext connection is a reader thread and a writer thread over a cloned
//! socket, and it stays exactly that — byte for byte the code that existed
//! before TLS, so the benchmark rigs cannot move. TLS record state cannot be
//! cloned, so a TLS connection's two threads SHARE one `ServerConnection`
//! behind a mutex that is never held across a blocking socket read: the reader
//! blocks on the socket, then takes the lock only to decrypt what arrived; the
//! writer takes it only to encrypt a reply. A single thread serving both
//! directions would have to poll the socket and the reply channel in turn,
//! adding up to a polling interval of latency to every reply. Encrypted bytes
//! reach the socket in the order they were produced because the socket's own
//! lock is taken before the TLS lock is released.
//!
//! The handshake runs on the connection's reader thread, after the connection
//! cap was checked, never on the accept thread; the socket's timeouts were set
//! before the TLS state existed, so a handshake stalled after `ClientHello` is
//! reaped like any idle connection.
//!
//! # Certificates reload without a restart
//!
//! The certificate, key, authority and revocation-list files are checked on an
//! interval; a replacement — what cert-manager, a renewal hook or a secret
//! mount produces — is loaded and swapped in for new handshakes, and in-flight
//! connections keep their TLS session. A replacement that does not load keeps
//! the current configuration serving and says so. One that loads is on the
//! audit trail, naming the certificate it serves and what verifies client
//! certificates, from the bytes it loaded, before a handshake is served under
//! it. It keeps the keys session tickets are sealed under, so a client
//! resumes its TLS session across the reload rather than making a full
//! handshake; the chain a resumed session presents is held to what the
//! reload serves, as below.
//!
//! What revokes a client certificate reaches the connections already open
//! too: each asks the lists serving now, at its LOGON, at every statement and
//! at every PULL and DISCARD ([`certificate_revoked`]), so one a reloaded
//! list names is refused at its next statement, and reads nothing more of
//! what its session holds. A session asks the lists once for each
//! configuration served, which each build of it numbers apart
//! ([`revocation_lists_served`]), and again only after a reload. One past its chain's notAfter is refused there as well,
//! whatever its session logged on with, and whether or not the server
//! authenticates sessions; a certificate's own session ends there too, as
//! its principal expires. A chain a client presents is admitted only if it
//! verifies again once the handshake is done, against the lists and the
//! time of that moment ([`TlsServing::admit`]): rustls takes a resumed
//! session's chain from its ticket unverified, and the handshake accepts
//! certificates this server cannot read, which would carry no notAfter and
//! nothing a list could name. Such a refusal is logged with its cause, once
//! a source an interval. The boot, and the first check of the interval
//! after a list passes its nextUpdate, report that list once for each
//! configuration loaded, since from then on it refuses the handshake of
//! every certificate it decides.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_bolt::PeerCert;
use engram_observe::counted;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConnection};

use crate::config::{ClientAuth, ConfigError, TlsSettings, TlsVersion};
use crate::{Route, ToEngine};

/// The TLS configuration new handshakes use, and what names the configured
/// authority a verified client certificate's chain ended at, and so whether
/// an administrative authority vouched for it (remediation plan M2).
pub struct TlsServing {
    config: Arc<rustls::ServerConfig>,
    /// `None` where no client certificate is asked for.
    roots: Option<Roots>,
    /// Which build of the configuration this is, numbered apart from every
    /// other the process has built ([`revocation_lists_served`]): what a
    /// session's revocation lists said of its certificate stands until the
    /// configuration serving is another one.
    generation: u64,
    /// When each source last had a line logged for a chain refused after
    /// its handshake, by its source prefix: a line a source an interval
    /// (see [`TlsServing::log_refused_chain`]).
    refusals_logged: Mutex<std::collections::BTreeMap<String, u64>>,
}

/// The sources [`TlsServing::log_refused_chain`] remembers at once. A source
/// past them while every one is within its interval is counted, and logs
/// nothing, so a flood from many sources writes a bounded number of lines.
const REFUSAL_SOURCES_LOGGED: usize = 1_024;

/// The handshake's client-certificate verification, to be run again on a
/// chain it accepted: the same anchors, algorithms and revocation lists, so
/// the same path, which rustls does not report and this keeps.
struct Roots {
    /// The provider's signature algorithms, as the handshake's verifier
    /// takes them.
    algs: &'static [&'static dyn rustls::pki_types::SignatureVerificationAlgorithm],
    /// Every certificate of both bundles, in the handshake verifier's order.
    anchors: Vec<rustls::pki_types::TrustAnchor<'static>>,
    /// The authority each of `anchors` is, by its index in `authorities`.
    owner: Vec<usize>,
    /// The configured authorities, one per key.
    authorities: Vec<Authority>,
    /// The revocation lists, parsed once.
    crls: Vec<webpki::CertRevocationList<'static>>,
    /// Each list's nextUpdate, in Unix seconds, by the file it came from.
    due: Vec<(String, u64)>,
}

/// Why a client chain a handshake accepted admits no connection now
/// (remediation plan L1).
#[derive(Debug)]
pub enum ChainRefused {
    /// A certificate on it is one this server cannot read: the handshake
    /// reads a serial number of any length, as RFC 5280 asks of a
    /// certificate's users, and this server's reader takes one of at most
    /// 21 bytes. What is not read has no notAfter to end its session and
    /// nothing a revocation list could name.
    Unreadable,
    /// It does not verify now, against the configured authorities and
    /// revocation lists: why, as the verification said.
    Unverified(webpki::Error),
}

impl ChainRefused {
    /// What an operator is told of it.
    pub fn cause(&self) -> String {
        match self {
            ChainRefused::Unreadable => {
                "a certificate on its chain cannot be read by this server (a serial number longer than RFC 5280 allows, \
                 say), so nothing could expire or revoke it"
                    .into()
            }
            ChainRefused::Unverified(webpki::Error::CertExpired { .. }) => {
                "a certificate on its chain has expired".into()
            }
            ChainRefused::Unverified(webpki::Error::CertRevoked) => {
                "a revocation list revokes a certificate on its chain".into()
            }
            ChainRefused::Unverified(webpki::Error::CrlExpired { .. }) => {
                "a revocation list that decides a certificate on its chain is past its nextUpdate".into()
            }
            ChainRefused::Unverified(webpki::Error::UnknownRevocationStatus) => {
                "no revocation list decides a certificate on its chain".into()
            }
            ChainRefused::Unverified(webpki::Error::CertDistrusted) => {
                "a certificate on its chain holds a distrusted public key, an authority's whose private key is known \
                 (RUSTSEC-2026-0382)"
                    .into()
            }
            ChainRefused::Unverified(e) => format!("its chain does not verify: {e}"),
        }
    }

    /// Why, as the audit trail's record of the refusal names it: the
    /// server's words, of a connection that `resumed` a TLS session or of
    /// one whose handshake was a full one.
    pub fn recorded(&self, resumed: bool) -> &'static str {
        use webpki::Error as E;
        match (self, resumed) {
            (ChainRefused::Unreadable, false) => {
                "after its handshake: a certificate on its chain cannot be read by this server"
            }
            (ChainRefused::Unreadable, true) => {
                "a resumed TLS session: a certificate on its chain cannot be read by this server"
            }
            (ChainRefused::Unverified(E::CertExpired { .. }), false) => {
                "after its handshake: a certificate on its chain has expired"
            }
            (ChainRefused::Unverified(E::CertExpired { .. }), true) => {
                "a resumed TLS session: a certificate on its chain has expired"
            }
            (ChainRefused::Unverified(E::CertRevoked), false) => {
                "after its handshake: a revocation list revokes a certificate on its chain"
            }
            (ChainRefused::Unverified(E::CertRevoked), true) => {
                "a resumed TLS session: a revocation list revokes a certificate on its chain"
            }
            (ChainRefused::Unverified(E::CrlExpired { .. }), false) => {
                "after its handshake: a revocation list that decides its chain is past its nextUpdate"
            }
            (ChainRefused::Unverified(E::CrlExpired { .. }), true) => {
                "a resumed TLS session: a revocation list that decides its chain is past its nextUpdate"
            }
            (ChainRefused::Unverified(E::UnknownRevocationStatus), false) => {
                "after its handshake: no revocation list decides a certificate on its chain"
            }
            (ChainRefused::Unverified(E::UnknownRevocationStatus), true) => {
                "a resumed TLS session: no revocation list decides a certificate on its chain"
            }
            (ChainRefused::Unverified(E::CertDistrusted), false) => {
                "after its handshake: a certificate on its chain holds a distrusted public key"
            }
            (ChainRefused::Unverified(E::CertDistrusted), true) => {
                "a resumed TLS session: a certificate on its chain holds a distrusted public key"
            }
            (ChainRefused::Unverified(_), false) => "after its handshake: its chain does not verify",
            (ChainRefused::Unverified(_), true) => "a resumed TLS session: its chain does not verify",
        }
    }
}

/// Why TLS refused a peer, when `e` — an error a `rustls::StreamOwned` read
/// or wrote with — is its TLS's refusal rather than the socket's failure,
/// in the words its audit record names it ([`refused_by_tls`]). For a
/// stream the accept loop's refuser negotiates, which runs no reader of its
/// own.
pub(crate) fn refused_because(e: &std::io::Error, handshaking: bool) -> Option<&'static str> {
    let tls = e.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>())?;
    Some(refused_by_tls(tls, handshaking))
}

/// Why rustls refused a connection, as the audit trail's record of it names
/// it: the server's words, never the client's — of its handshake, while
/// `handshaking`, and of the session after it otherwise.
fn refused_by_tls(e: &rustls::Error, handshaking: bool) -> &'static str {
    use rustls::CertificateError as C;
    use rustls::Error as E;
    if !handshaking {
        return match e {
            E::AlertReceived(_) => "the client ended its TLS session with an alert",
            _ => "the connection sent what its TLS session does not allow",
        };
    }
    match e {
        E::NoCertificatesPresented => "the handshake was refused: the client presented no certificate",
        E::InvalidCertificate(C::Expired | C::ExpiredContext { .. }) => {
            "the handshake was refused: the client's certificate has expired"
        }
        E::InvalidCertificate(C::NotValidYet | C::NotValidYetContext { .. }) => {
            "the handshake was refused: the client's certificate is not valid yet"
        }
        E::InvalidCertificate(C::Revoked) => "the handshake was refused: a revocation list revokes the client's certificate",
        E::InvalidCertificate(C::UnknownIssuer) => {
            "the handshake was refused: the client's certificate is from no authority this server trusts"
        }
        E::InvalidCertificate(C::ExpiredRevocationList | C::ExpiredRevocationListContext { .. }) => {
            "the handshake was refused: a revocation list that decides the client's certificate is past its nextUpdate"
        }
        E::InvalidCertificate(C::UnknownRevocationStatus) => {
            "the handshake was refused: no revocation list decides the client's certificate"
        }
        // rustls passes a verification error it has no variant for through
        // as the error itself: webpki's refusal of a chain holding a public
        // key it distrusts (RUSTSEC-2026-0382) is one.
        E::InvalidCertificate(C::Other(o))
            if o.0.downcast_ref::<webpki::Error>() == Some(&webpki::Error::CertDistrusted) =>
        {
            "the handshake was refused: a certificate on the client's chain holds a distrusted public key"
        }
        E::InvalidCertificate(_) => "the handshake was refused: the client's certificate does not verify",
        E::PeerIncompatible(_) => {
            "the handshake was refused: the client offered no TLS version or cipher suite this server accepts"
        }
        E::AlertReceived(_) => "the client ended the handshake with an alert",
        _ => "the handshake was refused: the client sent what TLS does not allow",
    }
}

/// What the handshake's own verification found for a chain.
struct Verified<'a> {
    /// The authority it ended at.
    authority: &'a Authority,
    /// Each intermediate it went through, as a revocation list names it.
    intermediates: Vec<engram_authz::CertSerial>,
    /// The last instant every one of those intermediates is valid at, in
    /// Unix milliseconds; `None` with no intermediate.
    not_after_ms: Option<u64>,
}

/// One configured client-certificate authority: every certificate of the
/// bundles that holds its key.
struct Authority {
    /// SHA-256 of its SubjectPublicKeyInfo, as [`PeerCert::spki_sha256`]
    /// is taken of a client's.
    spki_sha256: [u8; 32],
    /// Named by `tls.admin_client_ca`.
    administrative: bool,
}

impl TlsServing {
    /// The rustls configuration.
    pub fn rustls(&self) -> &Arc<rustls::ServerConfig> {
        &self.config
    }

    /// The client certificate `chain` — leaf first, as a handshake that
    /// verified it received it — as data, naming the configured authority
    /// nearest its leaf that it verified to, and whether that authority is
    /// an administrative one; and, along the path it verified through, when
    /// the first of its certificates expires and what a revocation list
    /// names each by (remediation plan L1). A chain that does not verify
    /// names no authority, and is no administrative authority's: it carries
    /// its leaf's own end and name alone.
    pub fn peer(&self, chain: &[CertificateDer<'_>]) -> Option<PeerCert> {
        let (leaf, intermediates) = chain.split_first()?;
        let mut cert = peer_cert(leaf)?;
        if let Ok(path) = self.path_of(leaf, intermediates) {
            along(&mut cert, path);
        }
        Some(cert)
    }

    /// The client certificate `chain` a handshake accepted, as
    /// [`TlsServing::peer`] names it, if it admits its connection now: if
    /// this server can read it, and it verifies at this moment against this
    /// configuration's authorities and lists, as a new handshake with it
    /// would. A resumed TLS session's chain is the one its ticket kept,
    /// which rustls verifies nothing of, so this is all that holds it to
    /// the configuration (remediation plan L1). `Err` names why not, and the
    /// connection is refused: one admitted with no certificate named could
    /// be ended by no notAfter and no revocation list.
    pub fn admit(&self, chain: &[CertificateDer<'_>]) -> Result<PeerCert, ChainRefused> {
        let (leaf, intermediates) = chain.split_first().ok_or(ChainRefused::Unreadable)?;
        let mut cert = peer_cert(leaf).ok_or(ChainRefused::Unreadable)?;
        along(&mut cert, self.path_of(leaf, intermediates)?);
        Ok(cert)
    }

    /// Whether `conn`, from `source`, whose handshake has completed under
    /// this configuration, is admitted by the client chain that handshake
    /// accepted ([`TlsServing::admit`]): `Ok` with the certificate it
    /// presented, `None` for none; `Err` with the cause its refusal is
    /// recorded with, the refusal counted and logged
    /// ([`TlsServing::log_refused_chain`]). Every connection is decided
    /// here, a served one by its reader and one past the connection cap by
    /// the thread that refuses it by name, so a chain that admits none is
    /// refused for its chain either way, never told the server is full.
    /// Decided on the chain the client presented, not on whether this
    /// server could read it: one it cannot read carries no identity, and
    /// would be admitted unnamed, beyond any notAfter or revocation list.
    pub fn admit_connection(
        &self,
        conn: &rustls::ServerConnection,
        source: &str,
    ) -> Result<Option<PeerCert>, &'static str> {
        let Some(chain) = conn.peer_certificates().filter(|cs| !cs.is_empty()) else {
            return Ok(None);
        };
        self.admit(chain).map(Some).map_err(|why| {
            let resumed = conn.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
            if resumed {
                counted!("server.tls resumed session refused: its client chain no longer verifies");
                engram_observe::sometimes!("server.a resumed TLS session was refused: its client chain no longer verifies");
            } else {
                counted!("server.tls connection refused after its handshake: its client chain admits none");
                engram_observe::sometimes!("server.a TLS connection was refused after its handshake: its client chain admits none");
            }
            self.log_refused_chain(source, resumed, &why);
            why.recorded(resumed)
        })
    }

    /// Log that a connection from `source` was refused after its handshake
    /// because its client chain admits none ([`TlsServing::admit`]), naming
    /// why: the first such refusal from a source in an interval of the
    /// audit trail's repeats writes a line, and the rest are counted, as
    /// the audit trail counts them into one record. A reload starts afresh.
    pub fn log_refused_chain(&self, source: &str, resumed: bool, why: &ChainRefused) {
        let key = engram_authz::source_prefix(source).into_owned();
        let first = first_this_interval(&mut lock(&self.refusals_logged), key, crate::unix_ms());
        if !first {
            counted!("server.tls chain refusal not logged: its source logged one this interval");
            return;
        }
        let what = if resumed { "a resumed TLS session" } else { "a TLS connection" };
        engram_observe::log_warn!(
            "[engram-server] {what} from {source} was refused after its handshake: {}; further refusals from \
             that source are counted, not logged, for {} s",
            // The verifier's account of the client's chain: escaped, so
            // nothing the chain carried can break the line.
            engram_observe::escape_for_log(&why.cause()),
            crate::audit::REPEAT_INTERVAL_MS / 1000
        );
    }

    /// Whether the revocation lists of this configuration name `peer`, or
    /// an intermediate it verified through: by its issuer and serial, as a
    /// list names what it revokes. Every list is asked, not only the first
    /// for an issuer as the handshake's verification asks, so of two lists
    /// for one issuer, a certificate either revokes is revoked. A
    /// configuration that verifies no client certificate revokes none.
    pub fn revokes(&self, peer: &PeerCert) -> bool {
        let Some(roots) = self.roots.as_ref() else {
            return false;
        };
        peer.chain_serials.iter().any(|c| {
            roots
                .crls
                .iter()
                // An entry that does not parse decides against the
                // certificate, as the handshake's verification would.
                .any(|l| l.issuer() == c.issuer.as_slice() && !matches!(l.find_serial(&c.serial), Ok(None)))
        })
    }

    /// The files of this configuration's revocation lists that are past
    /// their nextUpdate at `now_secs`: each now refuses the handshake of
    /// every certificate it decides, until it is replaced.
    pub fn stale_revocation_lists(&self, now_secs: u64) -> Vec<&str> {
        let mut stale: Vec<&str> = self
            .roots
            .iter()
            .flat_map(|r| r.due.iter())
            .filter(|(_, next)| now_secs >= *next)
            .map(|(file, _)| file.as_str())
            .collect();
        stale.dedup();
        stale
    }

    /// The path the chain verifies along to the authority NEAREST its leaf:
    /// the path the handshake's own verification finds. Path
    /// building tries every anchor before it goes on up through an
    /// intermediate, so of two authorities on the path, the lower names the
    /// chain, whatever order the client sent its intermediates in. Taking
    /// instead the first authority that accepted the chain named a workload
    /// authority an administrative one issued — SPIRE under an
    /// organisation's root — by that root whenever its certificates came
    /// with it in their chain, as SPIRE sends them: every certificate it
    /// minted was administrative. An administrative issuing authority under
    /// a workload root names its certificates the same way. The path is
    /// also what the session's end and its revocation are decided along: an
    /// intermediate the client sent that the path does not go through
    /// expires nothing and revokes nothing.
    ///
    /// It costs one verification of the chain more than the handshake's,
    /// whatever the client sends and however many authorities are
    /// configured: verification is bounded, and is run once. rustls does
    /// not report the path its own verification found. `Err` says why the
    /// chain verifies along no path now.
    fn path_of(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<Verified<'_>, ChainRefused> {
        // No authority is configured to verify a client certificate against.
        let unknown = || ChainRefused::Unverified(webpki::Error::UnknownIssuer);
        let roots = self.roots.as_ref().ok_or_else(unknown)?;
        let leaf = webpki::EndEntityCert::try_from(leaf).map_err(ChainRefused::Unverified)?;
        let crls: Vec<&webpki::CertRevocationList<'_>> = roots.crls.iter().collect();
        // The policies the handshake's verifier is built with (see
        // `server_config`): every certificate of the chain checked, a status
        // no list decides refused, a list past its nextUpdate deciding
        // nothing. Change one, change both.
        let revocation = webpki::RevocationOptionsBuilder::new(&crls).ok().map(|b| {
            b.with_depth(webpki::RevocationCheckDepth::Chain)
                .with_status_policy(webpki::UnknownStatusPolicy::Deny)
                .with_expiration_policy(webpki::ExpirationPolicy::Enforce)
                .build()
        });
        // A name proves nothing: only a path whose signatures verify up to
        // an anchor's key ends there.
        let path = leaf
            .verify_for_usage(
                roots.algs,
                &roots.anchors,
                intermediates,
                rustls::pki_types::UnixTime::now(),
                webpki::KeyUsage::client_auth(),
                revocation,
                None,
            )
            .map_err(ChainRefused::Unverified)?;
        let at = roots.anchors.iter().position(|a| a == path.anchor()).ok_or_else(unknown)?;
        let authority = roots
            .owner
            .get(at)
            .and_then(|o| roots.authorities.get(*o))
            .ok_or_else(unknown)?;
        let mut not_after_ms: Option<u64> = None;
        let mut serials = Vec::new();
        for c in path.intermediate_certificates() {
            serials.push(engram_authz::CertSerial {
                issuer: c.issuer().to_vec(),
                serial: c.serial().to_vec(),
            });
            // Verified, yet not necessarily readable here: the verification
            // reads a serial number of any length, this reader one of at
            // most 21 bytes. An intermediate whose notAfter cannot be read
            // would let the session outlive it, so the path is refused.
            let end = last_valid_ms(&c.der()).ok_or(ChainRefused::Unreadable)?;
            not_after_ms = Some(not_after_ms.map_or(end, |e| e.min(end)));
        }
        Ok(Verified {
            authority,
            intermediates: serials,
            not_after_ms,
        })
    }
}

/// Whether a refusal from the source `key` at `now`, in Unix milliseconds,
/// is the first of its interval by `logged`, when each source remembered
/// last was; the first is remembered as its source's last. At most
/// [`REFUSAL_SOURCES_LOGGED`] sources are remembered, those past their
/// interval forgotten to make room: a new source while every one is within
/// its interval is not the first of anything.
fn first_this_interval(logged: &mut std::collections::BTreeMap<String, u64>, key: String, now: u64) -> bool {
    let within = |at: u64| now.saturating_sub(at) < crate::audit::REPEAT_INTERVAL_MS;
    if logged.len() >= REFUSAL_SOURCES_LOGGED && !logged.contains_key(&key) {
        logged.retain(|_, at| within(*at));
    }
    match logged.get(&key) {
        Some(at) if within(*at) => false,
        None if logged.len() >= REFUSAL_SOURCES_LOGGED => false,
        _ => {
            logged.insert(key, now);
            true
        }
    }
}

/// Name `cert` along the path its chain verified through: by the authority
/// at its end, ending at the earliest notAfter on it, revoked by what names
/// any certificate on it.
fn along(cert: &mut PeerCert, path: Verified<'_>) {
    cert.root_spki_sha256 = Some(path.authority.spki_sha256);
    cert.administrative = path.authority.administrative;
    cert.not_after_ms = match (cert.not_after_ms, path.not_after_ms) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    cert.chain_serials.extend(path.intermediates);
}

/// The last instant `der` is valid at, in Unix milliseconds.
fn last_valid_ms(der: &CertificateDer<'_>) -> Option<u64> {
    use x509_cert::der::Decode;
    let cert = x509_cert::Certificate::from_der(der.as_ref()).ok()?;
    Some(through(&cert.tbs_certificate.validity.not_after))
}

/// The last instant a certificate whose notAfter is `not_after` is valid
/// at, in Unix milliseconds: the end of the second it names, which is the
/// last a certificate is valid in.
fn through(not_after: &x509_cert::time::Time) -> u64 {
    not_after.to_unix_duration().as_secs().saturating_mul(1000).saturating_add(999)
}

/// A revocation list's nextUpdate, in Unix seconds, if it names one.
fn next_update_secs(crl: &CertificateRevocationListDer<'_>) -> Option<u64> {
    use x509_cert::der::Decode;
    let list = x509_cert::crl::CertificateList::from_der(crl.as_ref()).ok()?;
    Some(list.tbs_cert_list.next_update?.to_unix_duration().as_secs())
}

/// SHA-256 of a DER SubjectPublicKeyInfo.
fn spki_digest(spki: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, spki);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// The certificates of the CA bundle `pem`, which the file names `what`.
fn bundle(pem: &[u8], what: &str) -> Result<Vec<CertificateDer<'static>>, ConfigError> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ConfigError::Invalid {
            detail: format!("{what} is not PEM: {e}"),
        })?;
    if certs.is_empty() {
        return Err(ConfigError::Invalid {
            detail: format!("{what} holds no certificate"),
        });
    }
    Ok(certs)
}

/// Build the rustls configuration `settings` describes, reading every file it
/// references.
pub fn server_config(settings: &TlsSettings) -> Result<TlsServing, ConfigError> {
    server_config_loaded(settings).map(|(serving, _)| serving)
}

/// What a TLS configuration was built from, as its reload's record names it
/// ([`record_reload`]): digests of the very bytes it was built from, so the
/// record names what is served even when a file is replaced again while it
/// is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded {
    /// The SHA-256 of the certificate it serves, the chain's first: what
    /// `openssl x509 -noout -fingerprint -sha256` prints of it.
    pub certificate: [u8; 32],
    /// What it verifies client certificates against, each by name with the
    /// SHA-256 of what was read: `admin_client_ca` and `client_ca`, the
    /// authority bundles' files, each when it is configured, and with
    /// revocation lists configured `crls`, their files one after another in
    /// their configured order. Empty when it asks for no client certificate.
    pub trust: Vec<(&'static str, [u8; 32])>,
}

/// [`server_config`], and what it was built from, read once.
pub fn server_config_loaded(settings: &TlsSettings) -> Result<(TlsServing, Loaded), ConfigError> {
    server_config_keeping(settings, None)
}

/// [`server_config_loaded`], sealing session tickets under `tickets` — the
/// keys of the configuration it replaces — or, with none, under keys of its
/// own. A reload keeps them (the owner's decision of 2026-10-17, item 67):
/// with fresh keys at each, a revocation list refreshed every hour or a
/// certificate renewed made every reconnecting driver's next connection a
/// full handshake. Nothing a ticket carries is taken on trust after a
/// reload: the chain a resumed session presents is verified again against
/// the lists and the time of its resumption ([`TlsServing::admit`]), so a
/// certificate a reloaded list revokes resumes nothing.
fn server_config_keeping(
    settings: &TlsSettings,
    tickets: Option<Arc<dyn rustls::server::ProducesTickets>>,
) -> Result<(TlsServing, Loaded), ConfigError> {
    let bad = |what: &str, e: &dyn std::fmt::Display| ConfigError::Invalid {
        detail: format!("{what}: {e}"),
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let versions: &[&'static rustls::SupportedProtocolVersion] = match settings.min_version {
        TlsVersion::Tls12 => &[&rustls::version::TLS13, &rustls::version::TLS12],
        TlsVersion::Tls13 => &[&rustls::version::TLS13],
    };

    let chain_pem = settings.certificate.read()?;
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&chain_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| bad("tls.certificate is not a PEM certificate chain", &e))?;
    let Some(leaf) = chain.first() else {
        return Err(ConfigError::Invalid {
            detail: "tls.certificate holds no certificate".into(),
        });
    };
    let mut loaded = Loaded {
        certificate: sha256(leaf.as_ref()),
        trust: Vec::new(),
    };
    let key_pem = settings.private_key.read()?;
    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|e| bad("tls.private_key is not a PEM private key", &e))?;

    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions)
        .map_err(|e| bad("tls.min_version", &e))?;
    let mut naming: Option<Roots> = None;
    let builder = match settings.client_auth {
        ClientAuth::None => builder.with_no_client_auth(),
        ClientAuth::Optional | ClientAuth::Required => {
            if settings.client_ca.is_none() && settings.admin_client_ca.is_none() {
                return Err(ConfigError::Invalid {
                    detail: "tls.client_auth needs tls.client_ca".into(),
                });
            }
            // A client certificate verifies against both bundles at once,
            // and each authority is remembered with the bundle it came
            // from: the administrative one first, so an authority in both
            // is an administrative one.
            let mut roots = RootCertStore::empty();
            // One authority per key, so a reissue of an authority's
            // certificate is the same authority; and which authority each
            // certificate of the bundles is.
            let mut authorities: Vec<Authority> = Vec::new();
            let mut owner: Vec<usize> = Vec::new();
            for (what, administrative, r) in [
                ("tls.admin_client_ca", true, settings.admin_client_ca.as_ref()),
                ("tls.client_ca", false, settings.client_ca.as_ref()),
            ] {
                let Some(r) = r else { continue };
                let pem = r.read()?;
                loaded.trust.push((what.strip_prefix("tls.").unwrap_or(what), sha256(&pem)));
                for c in bundle(&pem, what)? {
                    let unusable = |e: &dyn std::fmt::Display| bad(&format!("{what} holds an unusable certificate"), e);
                    roots.add(c.clone()).map_err(|e| unusable(&e))?;
                    let spki = {
                        use x509_cert::der::{Decode, Encode};
                        let parsed = x509_cert::Certificate::from_der(c.as_ref()).map_err(|e| unusable(&e))?;
                        let spki = parsed.tbs_certificate.subject_public_key_info.to_der().map_err(|e| unusable(&e))?;
                        spki_digest(&spki)
                    };
                    let at = match authorities.iter().position(|a| a.spki_sha256 == spki) {
                        Some(at) => at,
                        None => {
                            authorities.push(Authority {
                                spki_sha256: spki,
                                administrative,
                            });
                            authorities.len() - 1
                        }
                    };
                    owner.push(at);
                }
            }
            let mut crls = Vec::new();
            let mut due = Vec::new();
            let mut read = ring::digest::Context::new(&ring::digest::SHA256);
            for r in &settings.crls {
                let pem = r.read()?;
                let file = r
                    .watched_file()
                    .map_or_else(|| "a tls.crls list".to_string(), |p| p.display().to_string());
                read.update(&pem);
                for c in CertificateRevocationListDer::pem_slice_iter(&pem) {
                    let c = c.map_err(|e| bad("a tls.crls file is not a PEM CRL", &e))?;
                    // A list with no nextUpdate is refused by the verifier
                    // below: rustls takes none.
                    if let Some(next) = next_update_secs(&c) {
                        due.push((file.clone(), next));
                    }
                    crls.push(c);
                }
            }
            if !settings.crls.is_empty() {
                let mut d = [0u8; 32];
                d.copy_from_slice(read.finish().as_ref());
                loaded.trust.push(("crls", d));
            }
            let anchors = roots.roots.clone();
            // Its revocation policies, which `TlsServing::path_of` repeats to
            // find the same path, are rustls's defaults but one: a list past
            // its nextUpdate decides nothing (remediation plan L1), so a
            // certificate only it could decide is refused, rather than
            // admitted on what the list said when it was last brought up to
            // date — which a list nobody refreshes says for ever.
            let mut v = WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::clone(&provider),
            )
            .with_crls(crls.iter().cloned())
            .enforce_revocation_expiration();
            if settings.client_auth == ClientAuth::Optional {
                v = v.allow_unauthenticated();
            }
            let v = v
                .build()
                .map_err(|e| bad("the client-certificate verifier", &e))?;
            // After the verifier, which refuses a list it cannot use first.
            let crls = crls
                .iter()
                .map(|c| webpki::OwnedCertRevocationList::from_der(c.as_ref()).map(webpki::CertRevocationList::from))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| bad("a tls.crls file is not a usable CRL", &e))?;
            naming = Some(Roots {
                algs: provider.signature_verification_algorithms.all,
                anchors,
                owner,
                authorities,
                crls,
                due,
            });
            builder.with_client_cert_verifier(v)
        }
    };
    let mut cfg = builder
        .with_single_cert(chain, key)
        .map_err(|e| bad("tls.certificate and tls.private_key do not form a usable pair", &e))?;
    // Resumption: a reconnecting driver skips the full handshake, across a
    // reload too, whose configuration keeps the keys of the one it replaces.
    cfg.ticketer = match tickets {
        Some(kept) => kept,
        None => rustls::crypto::ring::Ticketer::new().map_err(|e| bad("the session-ticket key", &e))?,
    };
    Ok((
        TlsServing {
            config: Arc::new(cfg),
            roots: naming,
            generation: CONFIGURATIONS_BUILT.fetch_add(1, Ordering::Relaxed) + 1,
            refusals_logged: Mutex::default(),
        },
        loaded,
    ))
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut d = [0u8; 32];
    d.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref());
    d
}

fn hex(d: &[u8; 32]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// The current TLS configuration, swapped when its files change.
pub type SharedTlsConfig = Arc<arc_swap::ArcSwap<TlsServing>>;

/// How many TLS configurations the process has built: each build takes the
/// next number as its generation ([`TlsServing`]). Never reused, so a
/// configuration a reload swaps in is never taken for the one it replaced,
/// as the address of one freed could be. Published with the configuration
/// it numbers, through the swap.
static CONFIGURATIONS_BUILT: AtomicU64 = AtomicU64::new(0);

/// A server certificate OpenBao PKI signs (`[tls.bao_pki]`), renewed by the
/// thread that also watches the configuration's files ([`start_reloader`]):
/// one thread builds and swaps the configuration, so a renewal and a
/// replaced revocation list never race to store it.
pub struct Renewal {
    /// Has OpenBao sign a new certificate, held where the configuration
    /// reads it; when it expires, in seconds since the epoch.
    pub issue: Box<dyn FnMut() -> Result<u64, String> + Send>,
    /// When the certificate serving now expires, in seconds since the epoch.
    pub not_after_secs: u64,
}

/// How long the first retry of a failed renewal waits, in seconds. Each
/// failure in a row doubles it, up to [`RENEWAL_RETRY_MAX`].
const RENEWAL_RETRY: u64 = 5;

/// The longest a failed renewal waits before it is tried again, in seconds:
/// OpenBao is asked at most once a minute while it cannot sign, and a
/// certificate that has expired meanwhile is replaced within a minute of
/// OpenBao signing again.
const RENEWAL_RETRY_MAX: u64 = 60;

/// How long a renewal that has failed `failures` times in a row waits before
/// it is tried again, in seconds: [`RENEWAL_RETRY`], doubled for each
/// failure after the first, and never more than [`RENEWAL_RETRY_MAX`].
fn renewal_retry_after(failures: u32) -> u64 {
    let doublings = failures.saturating_sub(1).min(16);
    RENEWAL_RETRY.saturating_mul(1u64 << doublings).min(RENEWAL_RETRY_MAX)
}

/// Watch `settings`' files and swap `shared` when they change, until `ctl`
/// is asked to stop — and, with `renewal`, renew the certificate OpenBao
/// signed at two thirds of its life. Under `[tls.bao_pki]` the certificate
/// is OpenBao's and what verifies client certificates is still files: they
/// are checked every `reload_interval_secs` as with a certificate from a
/// file, and a revocation list replaced is served then, not at the next
/// renewal — whether renewals succeed or fail. A failed renewal keeps
/// serving the current certificate and is tried again, five seconds after
/// the attempt ended and twice as long after each failure in a row, up to
/// a minute; only an expired certificate stops new handshakes. A
/// certificate OpenBao signed whose configuration did not build, or whose
/// record the trail did not take, is held and built again at the retry,
/// and OpenBao is not asked to sign again until it is served or has itself
/// reached two thirds of its life. Each reload and renewal is on `audit`'s
/// trail before a handshake is served under it (`record_reload`).
pub fn start_reloader(
    ctl: &Arc<crate::control::Control>,
    settings: TlsSettings,
    shared: SharedTlsConfig,
    audit: Option<crate::audit::AuditHandle>,
    renewal: Option<Renewal>,
) {
    let files: Vec<std::path::PathBuf> = std::iter::once(&settings.certificate)
        .chain(std::iter::once(&settings.private_key))
        .chain(settings.client_ca.iter())
        .chain(settings.admin_client_ca.iter())
        .chain(settings.crls.iter())
        .filter_map(|r| r.watched_file().map(std::path::Path::to_path_buf))
        .collect();
    // The lists past their nextUpdate already reported, of the configuration
    // serving now: at the boot, and then as each passes it.
    let mut reported = std::collections::BTreeSet::new();
    report_stale_lists(&shared.load(), &mut reported);
    if files.is_empty() && renewal.is_none() {
        return;
    }
    let mut renewal = renewal.map(|r| {
        let issued_at = crate::unix_ms() / 1000;
        let next = renew_at(issued_at, r.not_after_secs);
        (r, next)
    });
    let stamp = move || -> Vec<Option<(std::time::SystemTime, u64)>> {
        files
            .iter()
            .map(|f| {
                std::fs::metadata(f)
                    .ok()
                    .and_then(|m| m.modified().ok().map(|t| (t, m.len())))
            })
            .collect()
    };
    let interval = Duration::from_secs(settings.reload_interval_secs);
    let stop = Arc::clone(ctl);
    // Taken HERE, not on the thread: the files as they were when the
    // configuration serving now was built from them. Taken on the thread, a
    // replacement written before the thread first ran was the baseline, and
    // was never seen as a change — a renewal that landed in the first
    // moments of a boot was simply not served.
    let mut last = stamp();
    ctl.must_spawn("tls-reload", None, move || {
        // A certificate OpenBao signed for a renewal that is not served yet
        // — its configuration did not build, or the trail did not take its
        // record: when it expires, and when it is itself due for renewal.
        // The next build that succeeds serves it, and OpenBao is not asked to
        // sign again meanwhile.
        let mut signed: Option<(u64, u64)> = None;
        // Renewals failed in a row, which space the next attempt.
        let mut failures: u32 = 0;
        loop {
            // The next file check, or the renewal if it is due first.
            let wait = match &renewal {
                Some((_, next)) => interval.min(Duration::from_secs(next.saturating_sub(crate::unix_ms() / 1000))),
                None => interval,
            };
            if stop.wait(wait) {
                break;
            }
            report_stale_lists(&shared.load(), &mut reported);
            let now_secs = crate::unix_ms() / 1000;
            let renew_due = renewal.as_ref().is_some_and(|(_, next)| now_secs >= *next);
            let now = stamp();
            if now == last && !renew_due {
                continue;
            }
            if let (true, Some((r, next))) = (renew_due, renewal.as_mut()) {
                // One held until it is due for renewal itself is not served:
                // OpenBao is asked for another.
                if signed.is_some_and(|(_, own)| now_secs >= own) {
                    signed = None;
                }
                if signed.is_none() {
                    match (r.issue)() {
                        Ok(not_after) => signed = Some((not_after, renew_at(crate::unix_ms() / 1000, not_after))),
                        Err(_) if stop.stopping() => break,
                        Err(e) => {
                            renewal_failed(&stop, r, next, &mut failures, &e);
                            // The certificate and key held are unchanged,
                            // so the files are checked as at any other
                            // wake: a renewal that keeps failing holds back
                            // no revocation list or client authority.
                            if now == last {
                                continue;
                            }
                        }
                    }
                }
            }
            // One build serves the files and the certificate OpenBao signed,
            // when there is one: the configuration reads both.
            let renewing = signed.is_some();
            let source = if renewing { "tls renewal from OpenBao PKI" } else { "tls reload" };
            // Its session tickets sealed under the keys serving now, so a
            // ticket issued before the reload resumes after it.
            let tickets = Arc::clone(&shared.load().config.ticketer);
            match server_config_keeping(&settings, Some(tickets)) {
                Ok((cfg, loaded)) => {
                    // Not served off the record: a reload the trail did not
                    // take is tried again at the next check, and a renewal at
                    // its retry, the current certificate serving meanwhile.
                    if !record_reload_unless(audit.as_ref(), source, &loaded, &|| stop.stopping()) {
                        // A stop cut its record's wait short: nothing failed.
                        if stop.stopping() {
                            break;
                        }
                        if let (true, Some((r, next))) = (renewing, renewal.as_mut()) {
                            renewal_failed(&stop, r, next, &mut failures, "the audit trail did not take its record");
                        }
                        continue;
                    }
                    shared.store(Arc::new(cfg));
                    last = now;
                    counted!("server.tls configuration reloaded");
                    crate::counters::TLS_RELOADS.fetch_add(1, Ordering::Relaxed);
                    match (signed.take(), renewal.as_mut()) {
                        (Some((not_after, _)), Some((r, next))) => {
                            r.not_after_secs = not_after;
                            *next = renew_at(crate::unix_ms() / 1000, not_after);
                            failures = 0;
                            engram_observe::log_line!(
                                "[engram-server] TLS certificate renewed from OpenBao PKI; new handshakes use it"
                            );
                        }
                        _ => engram_observe::log_line!(
                            "[engram-server] TLS certificates reloaded; new handshakes use them"
                        ),
                    }
                    reported.clear();
                    report_stale_lists(&shared.load(), &mut reported);
                    // Last: whoever waits on this database's reloads finds
                    // the new configuration serving.
                    stop.tls_reload_done(true);
                }
                Err(e) => {
                    // Keep serving the current certificate: a renewal that
                    // half-landed must not take the listener down. A file's
                    // reload is tried again at its next change, and a
                    // renewal at its retry.
                    last = now;
                    match (renewing, renewal.as_mut()) {
                        (true, Some((r, next))) => renewal_failed(&stop, r, next, &mut failures, &e.to_string()),
                        _ => {
                            counted!("server.tls reload refused");
                            engram_observe::sometimes!("server.a TLS reload was refused and the previous certificate kept");
                            crate::counters::TLS_RELOADS_REFUSED.fetch_add(1, Ordering::Relaxed);
                            engram_observe::log_warn!(
                                "[engram-server] TLS reload REFUSED, still serving the previous certificate: {e}"
                            );
                            stop.tls_reload_done(false);
                        }
                    }
                }
            }
        }
    });
}

/// A renewal from OpenBao PKI that failed with `e`: counted and said, and
/// tried again [`renewal_retry_after`] from now. From now, when the attempt
/// ended, not from when it began: an attempt that took longer than the wait
/// is not followed at once by another.
fn renewal_failed(ctl: &crate::control::Control, r: &Renewal, next: &mut u64, failures: &mut u32, e: &str) {
    *failures = failures.saturating_add(1);
    let after = renewal_retry_after(*failures);
    *next = crate::unix_ms() / 1000 + after;
    crate::counters::TLS_RELOADS_REFUSED.fetch_add(1, Ordering::Relaxed);
    engram_observe::log_warn!(
        "[engram-server] TLS renewal from OpenBao PKI FAILED, still serving the current certificate (expires at {}): \
         {e}; tried again in {after} s",
        r.not_after_secs
    );
    ctl.tls_reload_done(false);
}

/// When a certificate issued at `issued_at` and expiring at `not_after`,
/// both in seconds since the epoch, is renewed: at two thirds of its life.
fn renew_at(issued_at: u64, not_after: u64) -> u64 {
    let life = not_after.saturating_sub(issued_at).max(3);
    issued_at + life * 2 / 3
}

/// Report each revocation list of `serving` past its nextUpdate that
/// `reported` does not hold yet: from then on it refuses the handshake of
/// every certificate it decides, which an operator learns here rather than
/// from the clients refused.
fn report_stale_lists(serving: &TlsServing, reported: &mut std::collections::BTreeSet<String>) {
    for file in serving.stale_revocation_lists(crate::unix_ms() / 1000) {
        if reported.insert(file.to_string()) {
            counted!("server.tls revocation list past its next update");
            engram_observe::log_warn!(
                "[engram-server] TLS revocation list {file} is past its nextUpdate: every client certificate \
                 it decides is refused at its handshake until the list is replaced"
            );
        }
    }
}

/// Whether the revocation lists of the TLS configuration serving now —
/// `serving`, once the boot has built it — name a session's client
/// certificate or an intermediate it verified through, for
/// [`engram_bolt::SessionSecurity::certificate_revoked`], or, where sessions
/// do not authenticate, for [`engram_bolt::BoltServer::set_certificate_standing`]:
/// a certificate a reloaded list revokes is refused at its session's next
/// statement (remediation plan L1). Before the configuration is built,
/// nothing is revoked: no session exists yet to ask.
pub fn certificate_revoked(serving: &Arc<std::sync::OnceLock<SharedTlsConfig>>) -> engram_bolt::CertificateRevoked {
    let serving = Arc::clone(serving);
    Arc::new(move |peer: &PeerCert| serving.get().is_some_and(|t| t.load().revokes(peer)))
}

/// Which TLS configuration serves now — `serving`, once the boot has built
/// it — by its generation, for
/// [`engram_bolt::BoltServer::set_revocation_lists_served`]: a session asks
/// the revocation lists of its connection's certificate
/// ([`certificate_revoked`]) once for each, rather than walking every list
/// for every certificate of its chain at each PULL and statement. A reload
/// swaps in a configuration of another generation, so the first check after
/// it asks the reloaded lists. `0` before the configuration is built, which
/// no build is numbered.
pub fn revocation_lists_served(serving: &Arc<std::sync::OnceLock<SharedTlsConfig>>) -> engram_bolt::RevocationListsServed {
    let serving = Arc::clone(serving);
    Arc::new(move || serving.get().map_or(0, |t| t.load().generation))
}

/// Put a reload on `audit`'s trail, and wait until it is on disk: a `config`
/// record, the server's own, whose source is `source`, whose digest is the
/// SHA-256 fingerprint of the certificate served from then on — what
/// `openssl x509 -noout -fingerprint -sha256` prints, in lower case and
/// without the colons — and whose inputs are what verifies client
/// certificates from then on, each by name with its SHA-256 ([`Loaded`]).
/// Every digest is of the bytes the configuration served was built from,
/// never of a file read again. `false` — the trail did not take the record,
/// under `fail_closed`, and the reload must not be made. With no trail there
/// is nothing to wait for.
pub fn record_reload(audit: Option<&crate::audit::AuditHandle>, source: &str, loaded: &Loaded) -> bool {
    record_reload_unless(audit, source, loaded, &|| false)
}

/// [`record_reload`] for a thread a stop ends — the reloader's and the PKI
/// renewal's: its wait for the record is cut short once `stopping` says the
/// database is stopping, and the reload is not made. A stop during a
/// stalled trail waited the trail's ten seconds for that thread. A record
/// the trail took before the stop may still be written.
pub fn record_reload_unless(
    audit: Option<&crate::audit::AuditHandle>,
    source: &str,
    loaded: &Loaded,
    stopping: &dyn Fn() -> bool,
) -> bool {
    let Some(audit) = audit else {
        return true;
    };
    let inputs = loaded.trust.iter().map(|(name, d)| ((*name).to_string(), hex(d))).collect();
    let event = engram_audit::AuditEvent::config_built_from(source.to_string(), hex(&loaded.certificate), inputs);
    match crate::unmade::before_the_act(|| {
        audit.durable_unless(engram_authz::SYSTEM_REALM, None, None, event, crate::STOP_WITHIN, stopping)
    }) {
        Ok(_) => true,
        // The database is stopping: its thread ends, and nothing is
        // retried.
        Err(_) if stopping() => {
            counted!("server.tls reload given up: the database stopped while its record was waited for");
            false
        }
        Err(e) => {
            counted!("server.tls reload deferred: the audit trail did not take its record");
            engram_observe::sometimes!("server.a TLS reload was deferred: the audit trail did not take its record");
            engram_observe::log_line!(
                "[engram-server] TLS reload DEFERRED, still serving the previous certificate: {e}; \
                 retried at the next check"
            );
            false
        }
    }
}

/// A client certificate, as data: its own fields, naming no root — which
/// authority it verified to is [`TlsServing::peer`]'s to say. It carries its
/// own notAfter and what a revocation list names it by; the intermediates
/// it verified through add theirs in [`TlsServing::peer`].
pub fn peer_cert(der: &CertificateDer<'_>) -> Option<PeerCert> {
    use x509_cert::der::oid::AssociatedOid;
    use x509_cert::der::{Decode, Encode};
    use x509_cert::ext::pkix::SubjectAltName;
    use x509_cert::ext::pkix::name::GeneralName;

    let cert = x509_cert::Certificate::from_der(der.as_ref()).ok()?;
    let tbs = &cert.tbs_certificate;
    let spki_sha256 = spki_digest(&tbs.subject_public_key_info.to_der().ok()?);
    let mut san_uris = Vec::new();
    for ext in tbs.extensions.iter().flatten() {
        if ext.extn_id != SubjectAltName::OID {
            continue;
        }
        let Ok(san) = SubjectAltName::from_der(ext.extn_value.as_bytes()) else {
            continue;
        };
        for name in san.0 {
            if let GeneralName::UniformResourceIdentifier(u) = name {
                san_uris.push(u.to_string());
            }
        }
    }
    // Its issuer and serial as the revocation lists' parser reads them, so a
    // list's entry is compared with the bytes the list itself holds.
    let named = webpki::EndEntityCert::try_from(der).ok().map(|c| engram_authz::CertSerial {
        issuer: c.issuer().to_vec(),
        serial: c.serial().to_vec(),
    });
    Some(PeerCert {
        subject_dn: tbs.subject.to_string(),
        san_uris,
        spki_sha256,
        root_spki_sha256: None,
        administrative: false,
        not_after_ms: Some(through(&tbs.validity.not_after)),
        chain_serials: named.into_iter().collect(),
    })
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Serve one accepted connection over TLS: see the module docs for the thread
/// shape. Returns once both threads are running. `route` is the connection's
/// queue to the engine workers, whichever of them serves its session next;
/// `reply_rx` brings the session's replies already in the order it produced
/// them, whichever worker released each (see `crate::ReplyTo`). `unwritten`
/// is where the results its session's PULLs encode stay charged until the
/// writer has written them (`crate::unwritten`).
///
/// `Err` is a failure before the connection's reader exists, whose session
/// the caller closes. Once the reader's exit exists it owns the connection's
/// end, a reader that could not be started included: that is `Ok`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_connection(
    ctl: &Arc<crate::control::Control>,
    id: u64,
    stream: TcpStream,
    serving: Arc<TlsServing>,
    route: Arc<Route>,
    reply_rx: Receiver<Vec<u8>>,
    unwritten: Arc<crate::unwritten::Unwritten>,
    max_inflight: usize,
    live: Arc<AtomicUsize>,
    inflight: Arc<AtomicUsize>,
    audit: Option<crate::audit::AuditHandle>,
    pre: Option<(crate::PreAuthSlot, Duration, Option<Duration>)>,
    mut stops: crate::ConnectionStops,
) -> std::io::Result<()> {
    let conn = ServerConnection::new(Arc::clone(serving.rustls())).map_err(std::io::Error::other)?;
    let conn = Arc::new(Mutex::new(conn));
    let sock_w = Arc::new(Mutex::new(stream.try_clone()?));
    // The address a refused handshake is counted under.
    let source = stream.peer_addr().map_or_else(|_| "unknown".to_string(), |a| a.ip().to_string());
    let mut sock_r = stream;

    // Registered before its reader runs, so a stop that races the accept
    // still finds the socket; forgotten when the reader ends.
    ctl.register_connection(id, &sock_r);
    let registered = crate::control::Registered::new(ctl, id);
    live.fetch_add(1, Ordering::Relaxed);
    {
        let (conn, sock_w) = (Arc::clone(&conn), Arc::clone(&sock_w));
        // Tells the worker the connection has gone, and gives back its place
        // under the cap, however the reader ends — an unwind included, and a
        // spawn that fails, which drops the closure that owns it.
        let exit = crate::ReaderExit::new(id, Arc::clone(&route), live);
        let spawned = ctl.spawn(format!("conn-{id}-reader"), move || {
            let _exit = exit;
            let registered = registered;
            let mut buf = [0u8; 16 * 1024];
            let mut plain = Vec::new();
            let mut out_tls = Vec::new();
            let mut identified = false;
            // Owns the slot: a refused handshake, like every other return
            // below and an unwind, releases it as the thread ends.
            let mut watch = pre.map(|(p, d, idle)| crate::PreAuthWatch::new(p, d, idle));
            // Wakes often enough to see a stop (see `control::PolledRead`).
            let mut polled = crate::control::PolledRead::new();
            loop {
                if let Some(w) = watch.as_mut() {
                    let settled = w.settled();
                    if !w.arm(&sock_r) {
                        return;
                    }
                    if !settled {
                        polled.rearm();
                    }
                }
                // A client waiting on its statement's answer is not idle
                // (batch 3p, D5): while a statement runs on the connection,
                // or what it sent waits for a worker, the idle timeout counts
                // from the last poll that found it so, as the plain reader's
                // does — once its login is over.
                let held = watch.as_ref().is_none_or(crate::PreAuthWatch::settled);
                let busy = || held && (stops.busy() || inflight.load(Ordering::Acquire) > 0);
                let n = match polled.read_held(&mut sock_r, &mut buf, &registered, &busy) {
                    // The login deadline's timer: re-arm (see `PreAuthWatch`).
                    crate::control::Polled::TimedOut(e)
                        if watch.as_ref().is_some_and(|w| w.deadline_fired(&e)) =>
                    {
                        polled.rearm();
                        continue;
                    }
                    crate::control::Polled::Closed => return,
                    // The idle read timeout: the client sent nothing for that
                    // long, and nothing of its runs or waits.
                    crate::control::Polled::TimedOut(_) => {
                        stops.timed_out();
                        return;
                    }
                    // The database is closing: the reader goes, and its
                    // connection's statements run on for the close's grace.
                    crate::control::Polled::Stopped => {
                        stops.at_close();
                        return;
                    }
                    crate::control::Polled::Data(n) => n,
                };
                plain.clear();
                out_tls.clear();
                // Why the connection is refused, once it is: the cause its
                // audit record names.
                let mut refused: Option<&'static str> = None;
                let mut peer = None;
                let mut c = lock(&conn);
                let mut rd = &buf[..n];
                while !rd.is_empty() && refused.is_none() {
                    if c.read_tls(&mut rd).is_err() {
                        refused = Some("the connection sent TLS records this server could not take");
                        break;
                    }
                    if let Err(e) = c.process_new_packets() {
                        // rustls queued an alert; it is sent below.
                        counted!("server.tls connection refused");
                        engram_observe::sometimes!("server.a TLS connection was refused by its handshake");
                        refused = Some(refused_by_tls(&e, c.is_handshaking()));
                        break;
                    }
                    let mut tmp = [0u8; 16 * 1024];
                    loop {
                        match c.reader().read(&mut tmp) {
                            Ok(0) => break,
                            Ok(k) => plain.extend_from_slice(&tmp[..k]),
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(_) => {
                                refused = Some("the connection's TLS session ended without its close");
                                break;
                            }
                        }
                    }
                }
                if !identified && !c.is_handshaking() && refused.is_none() {
                    identified = true;
                    counted!("server.tls handshake completed");
                    crate::counters::TLS_HANDSHAKES.fetch_add(1, Ordering::Relaxed);
                    // Named by the authority it verified to, against the
                    // configuration this connection was built with, and held
                    // to that configuration's authorities and lists at this
                    // moment: a chain that does not verify now is refused, as
                    // a new handshake with it would be. A resumed session's
                    // chain is the one its ticket kept, which rustls verifies
                    // nothing of, so a certificate that had expired since, or
                    // that only a list now past its nextUpdate decided,
                    // resumed for the ticket's life (remediation plan L1).
                    match serving.admit_connection(&c, &source) {
                        Ok(cert) => peer = cert,
                        Err(cause) => refused = Some(cause),
                    }
                }
                while c.wants_write() {
                    if c.write_tls(&mut out_tls).is_err() {
                        break;
                    }
                }
                // A refusal decided above is counted before its alert is
                // written: whoever the alert reaches finds it counted. Counted
                // after the write, a client that read the alert and then the
                // count could find it not counted yet (ledger L-1541).
                let counted_before_said = refused.is_some();
                if counted_before_said {
                    crate::counters::TLS_REFUSALS.fetch_add(1, Ordering::Relaxed);
                }
                // The socket's lock BEFORE the TLS lock is released: bytes
                // reach the wire in the order the TLS state produced them.
                let mut s = lock(&sock_w);
                drop(c);
                if !out_tls.is_empty() && s.write_all(&out_tls).is_err() && refused.is_none() {
                    refused = Some("the server's TLS records could not be written to the connection");
                }
                drop(s);
                if let Some(cause) = refused {
                    if !counted_before_said {
                        crate::counters::TLS_REFUSALS.fetch_add(1, Ordering::Relaxed);
                    }
                    // Durable: the refusal is on the record before the
                    // connection is gone. This is the connection's own
                    // thread, so waiting here parks no one else. A refusal
                    // anyone can repeat at wire speed, so the first from
                    // this source in an interval is a record of its own
                    // and the rest are counted, in its peer's part of its
                    // source group's part of the share every
                    // unauthenticated peer takes (remediation plan M28, M31).
                    if let Some(a) = audit.as_ref() {
                        let _ = a.durable_charged(
                            engram_bolt::Charge {
                                share: engram_bolt::AuditShare::unauthenticated(&source),
                                repeats: engram_bolt::Repeats::BySource(&source),
                            },
                            engram_key::Realm(0),
                            None,
                            Some(id),
                            engram_audit::AuditEvent::tls_refused_because(cause),
                            Duration::from_secs(2),
                        );
                    }
                    return;
                }
                if let Some(cert) = peer {
                    counted!("server.tls client certificate verified");
                    // Known to the watchdog before the session is handed it:
                    // a reloaded list that names it stops the connection's
                    // statements and releases its results.
                    stops.presented(&cert);
                    if !route.send(ToEngine::Peer { cert }) {
                        stops.at_close();
                        return;
                    }
                }
                if plain.is_empty() {
                    continue;
                }
                // A test's way to make this thread panic, on what it
                // decrypted: no lock is held here, so the unwind poisons none
                // the writer takes.
                #[cfg(test)]
                crate::a_reader_that_panics::fire(&plain);
                // Before the bytes go on: a RESET is counted now
                // (remediation plan H11). It stops the statement the worker
                // is running, and one sent before it that has not begun yet
                // starts stopped; one sent after it runs, the session having
                // handled the RESET first.
                let lane = stops.saw(&plain);
                while inflight.load(Ordering::Acquire) >= max_inflight {
                    counted!("server.reader parked on backpressure");
                    // A stopped worker releases no credit (see `spawn_reader`).
                    if registered.stopping() {
                        stops.at_close();
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                // A test's way to hold this thread with what it decrypted.
                #[cfg(test)]
                let held = crate::a_connection_closed_by_its_server::before(&plain);
                // Closed by the server: nothing more is handed on (see
                // `spawn_reader`), and what was decrypted goes with it.
                if registered.closed() {
                    return;
                }
                inflight.fetch_add(plain.len(), Ordering::AcqRel);
                if !route.send(ToEngine::Bytes {
                    id,
                    data: std::mem::take(&mut plain),
                    at_us: crate::mono_micros(),
                    lane,
                }) {
                    stops.at_close();
                    return;
                }
                #[cfg(test)]
                crate::a_connection_closed_by_its_server::after(held);
            }
        });
        // A reader that never ran: the failed spawn dropped its closure, and
        // with it the exit, which gave back the place counted above and told
        // the worker the connection has gone. The connection is over, and
        // its end is the exit's alone: not an error the caller acts on too.
        if spawned.is_err() {
            return Ok(());
        }
    }
    // However the writer ends — and one that never starts drops this with
    // its closure — the results it had still to write are given back.
    let ends = crate::unwritten::WriterEnds::of(unwritten);
    // A writer that cannot start drops its receiver: the worker's next reply
    // fails to send and the session goes with it.
    let _ = ctl.spawn(format!("conn-{id}-writer"), move || {
        let ends = ends;
        let mut out = Vec::new();
        // Already in the order the session produced them, whichever worker
        // released each: the session's `ReplyTo` puts them back in order.
        // So the n-th reply received is the one at n in that order, which
        // is what a pulled result's hold rides on (`crate::unwritten`).
        for (at, bytes) in (0u64..).zip(reply_rx) {
            // The close marker: no reply is ever empty.
            if bytes.is_empty() {
                break;
            }
            // As much of the reply at a time as the TLS state takes: it
            // keeps a bounded buffer of unsent records (64 KiB by default)
            // and accepts no more plaintext while that is full. Handed a
            // whole reply in one `write_all`, it took the first 64 KiB and
            // refused the rest, and the writer ended without a word: a
            // result larger than that never arrived over TLS, and its client
            // waited on a connection nothing would write to again. So: some
            // plaintext in, its records out to the socket, and again.
            let mut timed_out = false;
            let mut write = |plain: &[u8]| {
                let mut rest = plain;
                while !rest.is_empty() {
                    out.clear();
                    let mut c = lock(&conn);
                    let Ok(taken) = c.writer().write(rest) else {
                        return false;
                    };
                    while c.wants_write() {
                        if c.write_tls(&mut out).is_err() {
                            break;
                        }
                    }
                    // The socket's lock before the TLS lock is released, as
                    // the reader does: bytes reach the wire in the order the
                    // TLS state produced them.
                    let mut s = lock(&sock_w);
                    drop(c);
                    if let Err(e) = s.write_all(&out) {
                        timed_out = crate::write_timed_out(&e);
                        return false;
                    }
                    // Nothing taken and nothing to send: the TLS state will
                    // take no more, and waiting on it would spin.
                    if taken == 0 && out.is_empty() {
                        return false;
                    }
                    rest = &rest[taken..];
                }
                true
            };
            if !ends.unwritten().write_reply(at, bytes, &mut write) {
                // A record cut off part-way: the TLS stream can carry nothing
                // more, not even its close.
                if timed_out {
                    crate::close_for_write_timeout(&lock(&sock_w));
                }
                return;
            }
        }
        out.clear();
        let mut c = lock(&conn);
        c.send_close_notify();
        while c.wants_write() {
            if c.write_tls(&mut out).is_err() {
                break;
            }
        }
        let mut s = lock(&sock_w);
        drop(c);
        let _ = s.write_all(&out);
        let _ = s.shutdown(std::net::Shutdown::Both);
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        REFUSAL_SOURCES_LOGGED, RENEWAL_RETRY, RENEWAL_RETRY_MAX, first_this_interval, refused_by_tls,
        renewal_retry_after,
    };
    use crate::audit::REPEAT_INTERVAL_MS;

    /// A handshake whose client chain holds a public key webpki distrusts
    /// (RUSTSEC-2026-0382) is recorded as refused for that key. rustls has no
    /// variant of its own for the refusal and passes webpki's error through,
    /// which the record read as any chain that does not verify; another error
    /// passed through that way still reads so.
    #[test]
    fn a_handshake_refused_for_a_distrusted_key_is_recorded_as_one() {
        let through = |e: webpki::Error| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::Other(rustls::OtherError(
                std::sync::Arc::new(e),
            )))
        };
        assert_eq!(
            refused_by_tls(&through(webpki::Error::CertDistrusted), true),
            "the handshake was refused: a certificate on the client's chain holds a distrusted public key"
        );
        assert_eq!(
            refused_by_tls(&through(webpki::Error::BadDer), true),
            "the handshake was refused: the client's certificate does not verify"
        );
    }

    /// A failed renewal from OpenBao PKI is tried again five seconds on,
    /// twice as long after each failure in a row, and never more than a
    /// minute on: OpenBao is not asked every five seconds for as long as it
    /// cannot sign, and a certificate expired meanwhile is not left
    /// unrenewed for long once it can.
    #[test]
    fn a_failed_renewal_backs_off_from_five_seconds_to_a_minute() {
        let waits: Vec<u64> = (1..=8).map(renewal_retry_after).collect();
        assert_eq!(waits, [5, 10, 20, 40, 60, 60, 60, 60]);
        assert_eq!(renewal_retry_after(0), RENEWAL_RETRY);
        assert_eq!(renewal_retry_after(u32::MAX), RENEWAL_RETRY_MAX);
    }

    /// A chain refused after its handshake is logged once a source an
    /// interval, and a flood from more sources than are remembered writes
    /// no more lines than that: a source past them is counted, not logged,
    /// until the interval lets the others go.
    #[test]
    fn a_refused_chain_is_logged_once_a_source_an_interval_and_a_flood_of_sources_is_bounded() {
        let mut logged = std::collections::BTreeMap::new();
        assert!(first_this_interval(&mut logged, "10.0.0.1".into(), 1_000), "the first refusal");
        assert!(!first_this_interval(&mut logged, "10.0.0.1".into(), 1_000 + REPEAT_INTERVAL_MS - 1));
        assert!(first_this_interval(&mut logged, "10.0.0.1".into(), 1_000 + REPEAT_INTERVAL_MS), "the next interval's");
        let at = 10 * REPEAT_INTERVAL_MS;
        let mut lines = 0;
        for n in 0..2 * REFUSAL_SOURCES_LOGGED {
            lines += usize::from(first_this_interval(&mut logged, format!("source-{n}"), at));
        }
        assert_eq!(lines, REFUSAL_SOURCES_LOGGED, "a flood of sources wrote a line for each");
        assert!(logged.len() <= REFUSAL_SOURCES_LOGGED, "a flood of sources was remembered whole");
        assert!(
            first_this_interval(&mut logged, "a newcomer".into(), at + REPEAT_INTERVAL_MS),
            "a source after the flood's interval was not logged"
        );
    }
}
