//! The test suite's TLS: what every test that talks to a server connects
//! through.
//!
//! Production serves Bolt over TLS, so the tests do too: a test's server is
//! configured as a deployment's is, with `[tls]` set and no development
//! profile, and its clients verify the certificate it presents. A suite that
//! ran over plaintext would test a transport no deployment runs, and a TLS
//! regression would fail nothing. `cargo xtask hygiene` holds every test to
//! this crate ("tests reach a server over TLS"), and lists, with their
//! reasons, the few that test the plaintext policy itself.
//!
//! # One authority per test binary
//!
//! [`pki`] is the binary's authority, made on first use: an ECDSA P-256 CA,
//! a server certificate it issued for `localhost`, `127.0.0.1`, `127.0.0.2`
//! and `::1`, and that certificate's key, written once to files a server's
//! `[tls]` section names ([`Pki::tls_section`]). They are never deleted while
//! the process runs, since every TLS server rereads them each
//! `reload_interval_secs`; directories other runs left are pruned once they
//! are a day old. [`Authority::new`] makes another, for a foreign authority,
//! an administrative one, or a server a client must not trust.
//!
//! # Clients verify
//!
//! Every client configuration here trusts one authority and verifies the
//! chain and the name: the address connected to, or the host name a test
//! gives. There is no way to accept a certificate unverified, and the hygiene
//! gate refuses one anywhere in test code. Resumption is off, so each
//! connection is a full, verified handshake.
//!
//! A connection's handshake is completed when it is made ([`stream`]), not on
//! its first write, so a session these helpers hand back is a TLS session,
//! and a peer that does not speak TLS is refused by name, at once.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

pub use engram_bolt::client::{Client, Logon};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType, SerialNumber,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};

/// How long a handshake may take before it is refused as timed out: the
/// socket's read and write timeouts while it runs. A debug build answers in
/// milliseconds; a server that never answers is the case this bounds.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How old a directory another run left must be before it is pruned. Long
/// enough that no test binary still running can own it.
const PRUNE_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

/// The handshakes this process's clients completed.
static HANDSHAKES: AtomicU64 = AtomicU64::new(0);

/// Further authorities made so far, for their directories' names.
static AUTHORITIES: AtomicU64 = AtomicU64::new(0);

// ─── The authority ──────────────────────────────────────────────────────────

/// The test binary's one authority: what [`pki`] returns. An [`Authority`]
/// like any other, made once per process.
pub type Pki = Authority;

/// The test binary's authority, its server certificate and its key, made on
/// first use. Every server a test configures with [`Pki::tls_section`]
/// presents its certificate, and every client the free functions here make
/// trusts it alone.
pub fn pki() -> &'static Pki {
    static PKI: OnceLock<Authority> = OnceLock::new();
    PKI.get_or_init(|| Authority::in_dir("engram test authority", process_dir().to_path_buf()))
}

/// A certificate authority, a server certificate it issued, and the files a
/// server's `[tls]` section names.
pub struct Authority {
    issuer: CertifiedIssuer<'static, KeyPair>,
    ca_pem: String,
    server_chain: Vec<CertificateDer<'static>>,
    server_pem: String,
    server_key_pem: String,
    dir: PathBuf,
    client_config: OnceLock<Arc<ClientConfig>>,
}

/// Whether a server asks for a client certificate, for
/// [`Authority::client_auth_lines`]: the configuration file's
/// `client_auth`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuth {
    /// A connection without a certificate this authority issued is refused.
    Required,
    /// A certificate is asked for, and verified if one is presented.
    Optional,
}

/// A client certificate an authority issued, with its key: what
/// [`Authority::client_config_as`] presents.
#[derive(Clone)]
pub struct ClientIdentity {
    /// The certificate, PEM.
    pub cert_pem: String,
    /// Its private key, PEM.
    pub key_pem: String,
    /// The certificate, DER: what the server reads as the peer's.
    pub der: CertificateDer<'static>,
}

/// A copy of an authority's server certificate, its key and the CA, in a
/// directory of a test's own: for a test that replaces or reloads the
/// certificate under a running server.
#[derive(Debug, Clone)]
pub struct ServerFiles {
    /// The server's certificate chain, PEM.
    pub certificate: PathBuf,
    /// Its private key, PEM.
    pub private_key: PathBuf,
    /// The CA certificate, PEM.
    pub ca: PathBuf,
}

impl ServerFiles {
    /// The `[tls]` section naming these files.
    pub fn tls_section(&self) -> String {
        tls_section(&self.certificate, &self.private_key)
    }
}

impl Authority {
    /// A further authority named `name`, with its own server certificate and
    /// files, made at each call. A foreign authority, an administrative one,
    /// or a server the binary's clients must not trust.
    pub fn new(name: &str) -> Authority {
        let n = AUTHORITIES.fetch_add(1, Ordering::Relaxed);
        Authority::in_dir(name, process_dir().join(format!("authority-{n}")))
    }

    fn in_dir(name: &str, dir: PathBuf) -> Authority {
        let mut ca = CertificateParams::new(Vec::<String>::new()).expect("the authority's parameters");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        ca.distinguished_name.push(DnType::CommonName, name);
        let issuer = CertifiedIssuer::self_signed(ca, new_key()).expect("the authority signs itself");

        let key = new_key();
        let mut server = CertificateParams::new(vec!["localhost".to_string()]).expect("the server's parameters");
        for ip in ["127.0.0.1", "127.0.0.2", "::1"] {
            server.subject_alt_names.push(SanType::IpAddress(ip.parse().expect("an address")));
        }
        server.distinguished_name.push(DnType::CommonName, "engram test server");
        server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = server.signed_by(&key, &issuer).expect("the authority signs the server's certificate");

        let ca_pem = issuer.pem();
        let authority = Authority {
            server_chain: vec![cert.der().clone()],
            server_pem: cert.pem(),
            server_key_pem: key.serialize_pem(),
            ca_pem,
            issuer,
            dir,
            client_config: OnceLock::new(),
        };
        fs::create_dir_all(&authority.dir).expect("the authority's directory");
        write(&authority.ca_file(), &authority.ca_pem);
        write(&authority.certificate_file(), &authority.server_pem);
        write(&authority.private_key_file(), &authority.server_key_pem);
        authority
    }

    /// The CA certificate, PEM.
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    /// Where the CA certificate is written.
    pub fn ca_file(&self) -> PathBuf {
        self.dir.join("ca.pem")
    }

    /// Where the server certificate is written.
    pub fn certificate_file(&self) -> PathBuf {
        self.dir.join("server.pem")
    }

    /// Where the server certificate's private key is written.
    pub fn private_key_file(&self) -> PathBuf {
        self.dir.join("server.key")
    }

    /// The `[tls]` section a server presenting this authority's server
    /// certificate is configured with:
    /// `[tls]\ncertificate = 'file:…'\nprivate_key = 'file:…'\n`, its paths
    /// TOML literal strings, so a Windows path survives. Lines a test adds
    /// under `[tls]` follow it.
    pub fn tls_section(&self) -> String {
        tls_section(&self.certificate_file(), &self.private_key_file())
    }

    /// The `[tls]` lines that ask for client certificates this authority
    /// issued: `client_auth = …\nclient_ca = 'file:…'\n`, for after
    /// [`Authority::tls_section`].
    pub fn client_auth_lines(&self, auth: ClientAuth) -> String {
        let mode = match auth {
            ClientAuth::Required => "required",
            ClientAuth::Optional => "optional",
        };
        format!("client_auth = \"{mode}\"\nclient_ca = {}\n", file_reference(&self.ca_file()))
    }

    /// The configuration a server with no security configuration of its own
    /// is given instead: authentication off, and this authority's `[tls]`.
    pub fn unauthenticated_config(&self) -> String {
        format!("[auth]\nmode = \"off\"\n\n{}", self.tls_section())
    }

    /// A copy of the server certificate, its key and the CA in `dir`, for a
    /// test that replaces or reloads them under a running server.
    pub fn write_server_files(&self, dir: &Path) -> ServerFiles {
        fs::create_dir_all(dir).expect("the server files' directory");
        let files = ServerFiles {
            certificate: dir.join("server.pem"),
            private_key: dir.join("server.key"),
            ca: dir.join("ca.pem"),
        };
        write(&files.certificate, &self.server_pem);
        write(&files.private_key, &self.server_key_pem);
        write(&files.ca, &self.ca_pem);
        files
    }

    /// A client certificate this authority issues for `cn`, carrying the
    /// SPIFFE ID `spiffe` as a URI name when there is one, with serial
    /// number `serial` and extended key usage clientAuth.
    pub fn client_identity(&self, cn: &str, spiffe: Option<&str>, serial: u64) -> ClientIdentity {
        let key = new_key();
        let mut p = CertificateParams::new(Vec::<String>::new()).expect("the client's parameters");
        if let Some(uri) = spiffe {
            p.subject_alt_names = vec![SanType::URI(uri.try_into().expect("a SPIFFE ID is ASCII"))];
        }
        p.distinguished_name.push(DnType::CommonName, cn);
        p.serial_number = Some(SerialNumber::from(serial));
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cert = p.signed_by(&key, &self.issuer).expect("the authority signs the client's certificate");
        ClientIdentity {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            der: cert.der().clone(),
        }
    }

    /// The authority itself, for what a test mints in its own file: a
    /// revocation list, an intermediate, a certificate dated oddly.
    pub fn issuer(&self) -> &CertifiedIssuer<'static, KeyPair> {
        &self.issuer
    }

    /// A client configuration that trusts this authority alone and presents
    /// no certificate, built once: the ring provider, rustls's default
    /// versions, and resumption off, so every connection is a full, verified
    /// handshake.
    pub fn client_config(&self) -> Arc<ClientConfig> {
        Arc::clone(self.client_config.get_or_init(|| self.client(rustls::DEFAULT_VERSIONS, None)))
    }

    /// [`Authority::client_config`], presenting `identity`.
    pub fn client_config_as(&self, identity: &ClientIdentity) -> Arc<ClientConfig> {
        self.client(rustls::DEFAULT_VERSIONS, Some(identity))
    }

    /// [`Authority::client_config`], offering only `versions`
    /// (`&[&rustls::version::TLS12]`, say).
    pub fn client_config_versions(&self, versions: &[&'static rustls::SupportedProtocolVersion]) -> Arc<ClientConfig> {
        self.client(versions, None)
    }

    fn client(
        &self,
        versions: &[&'static rustls::SupportedProtocolVersion],
        identity: Option<&ClientIdentity>,
    ) -> Arc<ClientConfig> {
        let builder = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(versions)
            .expect("the ring provider offers these versions")
            .with_root_certificates(self.roots());
        let mut cfg = match identity {
            None => builder.with_no_client_auth(),
            Some(id) => builder
                .with_client_auth_cert(
                    vec![id.der.clone()],
                    PrivateKeyDer::from_pem_slice(id.key_pem.as_bytes()).expect("the client's key"),
                )
                .expect("the client's certificate and key"),
        };
        cfg.resumption = rustls::client::Resumption::disabled();
        Arc::new(cfg)
    }

    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.issuer.der().clone()).expect("the authority is a root");
        roots
    }

    /// A server configuration presenting this authority's server
    /// certificate, for a test's own stand-in server: it asks for a client
    /// certificate, verifies one presented against this authority, and
    /// admits a client without one.
    pub fn server_config(&self) -> Arc<ServerConfig> {
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(self.roots()), provider())
            .allow_unauthenticated()
            .build()
            .expect("the client verifier");
        let cfg = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .expect("the ring provider offers these versions")
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                self.server_chain.clone(),
                PrivateKeyDer::from_pem_slice(self.server_key_pem.as_bytes()).expect("the server's key"),
            )
            .expect("the server's certificate and key");
        Arc::new(cfg)
    }

    /// The server side of a handshake on `sock`, completed before it
    /// returns: for a test's own stand-in server, which a client of this
    /// crate then talks to.
    pub fn accept(&self, socket: TcpStream) -> io::Result<ServerStream> {
        let mut socket = socket;
        socket.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        socket.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
        let mut server = ServerConnection::new(self.server_config()).map_err(io::Error::other)?;
        while server.is_handshaking() {
            server.complete_io(&mut socket)?;
        }
        socket.set_read_timeout(None)?;
        socket.set_write_timeout(None)?;
        Ok(ServerStream {
            tls: StreamOwned::new(server, socket),
        })
    }
}

/// The directory this process's authorities write to:
/// `<test exe dir>/engram-test-tls/<exe stem>-<pid>`. Beside the test
/// binary, so two checkouts' runs — on two drives, say — never share one.
fn process_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let exe = std::env::current_exe().expect("the test binary's path");
        let base = exe.parent().expect("the test binary's directory").join("engram-test-tls");
        let stem = exe.file_stem().and_then(|s| s.to_str()).unwrap_or("test");
        let dir = base.join(format!("{stem}-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("the test authority's directory");
        prune(&base, &dir);
        dir
    })
}

/// Remove the directories under `base` that other runs left and that are
/// more than a day old: a running server rereads its files, so a directory
/// is never removed while the run that made it may still be serving.
// The one clock read: a directory's age is measured against the wall clock.
#[allow(clippy::disallowed_methods)]
fn prune(base: &Path, own: &Path) {
    let now = std::time::SystemTime::now();
    let Ok(entries) = fs::read_dir(base) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path == own || !path.is_dir() {
            continue;
        }
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .is_ok_and(|at| now.duration_since(at).is_ok_and(|age| age > PRUNE_AFTER));
        if old {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

fn new_key() -> KeyPair {
    KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("an ECDSA P-256 key")
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn write(path: &Path, text: &str) {
    fs::write(path, text).unwrap_or_else(|e| panic!("writing {}: {e}", path.display()));
}

/// `path` as a configuration file's `file:` reference, in a TOML literal
/// string: no escaping, so a Windows path survives.
fn file_reference(path: &Path) -> String {
    let shown = path.display().to_string();
    assert!(!shown.contains('\''), "a TOML literal string cannot hold {shown}");
    format!("'file:{shown}'")
}

fn tls_section(certificate: &Path, private_key: &Path) -> String {
    format!(
        "[tls]\ncertificate = {}\nprivate_key = {}\n",
        file_reference(certificate),
        file_reference(private_key)
    )
}

// ─── Where a client connects ────────────────────────────────────────────────

/// Where a client connects, and the name the server's certificate must
/// carry: an address — the certificate must name its IP — or a host name and
/// port, or `(address, name)`, whose name the certificate must carry
/// whatever the address is.
pub trait Peer {
    /// The addresses to try, in order, and the name to verify.
    fn peer(&self) -> io::Result<(Vec<SocketAddr>, ServerName<'static>)>;
}

impl Peer for SocketAddr {
    fn peer(&self) -> io::Result<(Vec<SocketAddr>, ServerName<'static>)> {
        Ok((vec![*self], ServerName::IpAddress(self.ip().into())))
    }
}

impl Peer for str {
    fn peer(&self) -> io::Result<(Vec<SocketAddr>, ServerName<'static>)> {
        if let Ok(addr) = self.parse::<SocketAddr>() {
            return addr.peer();
        }
        let host = self.rsplit_once(':').map_or(self, |(h, _)| h);
        let name = ServerName::try_from(host.trim_matches(['[', ']']).to_string())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{self}: {e}")))?;
        Ok((self.to_socket_addrs()?.collect(), name))
    }
}

impl Peer for String {
    fn peer(&self) -> io::Result<(Vec<SocketAddr>, ServerName<'static>)> {
        self.as_str().peer()
    }
}

impl Peer for (SocketAddr, &str) {
    fn peer(&self) -> io::Result<(Vec<SocketAddr>, ServerName<'static>)> {
        let name = ServerName::try_from(self.1.to_string())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{}: {e}", self.1)))?;
        Ok((vec![self.0], name))
    }
}

/// The addresses a host name resolved to, and the name: what
/// [`stream_over`] is handed when the caller knows where its server is by
/// name, so the socket is checked against every address that name gives.
impl Peer for (&[SocketAddr], &str) {
    fn peer(&self) -> io::Result<(Vec<SocketAddr>, ServerName<'static>)> {
        let server = ServerName::try_from(self.1.to_string())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{}: {e}", self.1)))?;
        Ok((self.0.to_vec(), server))
    }
}

impl<T: Peer + ?Sized> Peer for &T {
    fn peer(&self) -> io::Result<(Vec<SocketAddr>, ServerName<'static>)> {
        (**self).peer()
    }
}

// ─── The client stream ──────────────────────────────────────────────────────

/// A client's TLS session over TCP, its handshake complete: what every
/// helper here connects. Reads see the server's plaintext only; a
/// [`Stream::peek`] or [`Stream::answered_within`] reads ahead into a buffer
/// the next read is served from, since a peek at the socket would see TLS
/// records — the server's session tickets among them — not its replies.
pub struct Stream {
    tls: StreamOwned<ClientConnection, TcpStream>,
    ahead: Vec<u8>,
}

/// What a completed handshake negotiated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Negotiated {
    /// The protocol version.
    pub version: rustls::ProtocolVersion,
    /// The cipher suite.
    pub cipher_suite: rustls::CipherSuite,
    /// The certificate chain the server presented, leaf first.
    pub server_chain: Vec<CertificateDer<'static>>,
    /// Whether the session was resumed. Never, from this crate's own
    /// configurations, which keep no sessions.
    pub resumed: bool,
}

impl Stream {
    /// Set the socket's read timeout.
    pub fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.tls.sock.set_read_timeout(d)
    }

    /// Set the socket's write timeout.
    pub fn set_write_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.tls.sock.set_write_timeout(d)
    }

    /// Set the socket's `TCP_NODELAY`.
    pub fn set_nodelay(&self, on: bool) -> io::Result<()> {
        self.tls.sock.set_nodelay(on)
    }

    /// The socket's local address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tls.sock.local_addr()
    }

    /// The server's address.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.tls.sock.peer_addr()
    }

    /// The socket the session runs over.
    pub fn get_ref(&self) -> &TcpStream {
        &self.tls.sock
    }

    /// End the session as a client does: TLS's `close_notify`, then the
    /// socket's write half.
    pub fn shutdown(&mut self) -> io::Result<()> {
        self.tls.conn.send_close_notify();
        while self.tls.conn.wants_write() {
            self.tls.conn.write_tls(&mut self.tls.sock)?;
        }
        self.tls.sock.flush()?;
        self.tls.sock.shutdown(Shutdown::Write)
    }

    /// What the handshake negotiated.
    pub fn negotiated(&self) -> Negotiated {
        negotiated(&self.tls.conn)
    }

    /// Whether the server sent anything within `within` — `Ok(false)` if it
    /// sent nothing, an error if it closed the connection first. What it
    /// sent is kept for the next read.
    pub fn answered_within(&mut self, within: Duration) -> io::Result<bool> {
        if !self.ahead.is_empty() {
            return Ok(true);
        }
        let before = self.tls.sock.read_timeout()?;
        self.tls.sock.set_read_timeout(Some(within))?;
        let mut buf = [0u8; 16 * 1024];
        let read = self.tls.read(&mut buf);
        self.tls.sock.set_read_timeout(before)?;
        match read {
            Ok(0) => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the server closed the connection")),
            Ok(n) => {
                self.ahead.extend_from_slice(&buf[..n]);
                Ok(true)
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// The server's next bytes, left for the next read, as
    /// `TcpStream::peek` leaves them: waits for some under the socket's read
    /// timeout, and `Ok(0)` once the connection is closed.
    pub fn peek(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.ahead.is_empty() {
            let mut buf = [0u8; 16 * 1024];
            let n = self.tls.read(&mut buf)?;
            self.ahead.extend_from_slice(&buf[..n]);
        }
        let n = out.len().min(self.ahead.len());
        out[..n].copy_from_slice(&self.ahead[..n]);
        Ok(n)
    }

    /// Whether the server closes the connection, sending nothing more for
    /// `within` before it does: whatever it sends first — a reply, an
    /// alert — is read and dropped. Its `close_notify`, a reset, or the end
    /// of the socket with no `close_notify` is its close; after a
    /// `close_notify` or an alert, the socket's own end is waited for too.
    pub fn closed_within(mut self, within: Duration) -> bool {
        self.ahead.clear();
        if self.tls.sock.set_read_timeout(Some(within)).is_err() {
            return true;
        }
        let mut buf = [0u8; 16 * 1024];
        loop {
            match self.tls.read(&mut buf) {
                Ok(0) => return socket_closed(&mut self.tls.sock),
                Ok(_) => {}
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => return false,
                Err(e) if e.kind() == io::ErrorKind::InvalidData => return socket_closed(&mut self.tls.sock),
                Err(_) => return true,
            }
        }
    }
}

/// Whether `sock`'s peer ends it, sending nothing more for its read timeout:
/// read until the end, a reset, or the timeout.
fn socket_closed(sock: &mut TcpStream) -> bool {
    let mut buf = [0u8; 16 * 1024];
    loop {
        match sock.read(&mut buf) {
            Ok(0) => return true,
            Ok(_) => {}
            Err(e) => return !matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut),
        }
    }
}

fn negotiated(conn: &ClientConnection) -> Negotiated {
    Negotiated {
        version: conn.protocol_version().expect("a completed handshake has a version"),
        cipher_suite: conn
            .negotiated_cipher_suite()
            .map(|s| s.suite())
            .expect("a completed handshake has a cipher suite"),
        server_chain: conn.peer_certificates().map(<[_]>::to_vec).unwrap_or_default(),
        resumed: conn.handshake_kind() == Some(rustls::HandshakeKind::Resumed),
    }
}

impl Read for Stream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if !self.ahead.is_empty() {
            let n = out.len().min(self.ahead.len());
            out[..n].copy_from_slice(&self.ahead[..n]);
            self.ahead.drain(..n);
            return Ok(n);
        }
        self.tls.read(out)
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tls.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tls.flush()
    }
}

impl fmt::Debug for Stream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stream")
            .field("peer", &self.tls.sock.peer_addr().ok())
            .field("version", &self.tls.conn.protocol_version())
            .finish_non_exhaustive()
    }
}

/// The server side of a handshake [`Authority::accept`] completed, for a
/// test's own stand-in server.
pub struct ServerStream {
    tls: StreamOwned<ServerConnection, TcpStream>,
}

impl ServerStream {
    /// The certificate chain the client presented, leaf first: empty when it
    /// presented none.
    pub fn client_chain(&self) -> Vec<CertificateDer<'static>> {
        self.tls.conn.peer_certificates().map(<[_]>::to_vec).unwrap_or_default()
    }

    /// The protocol version the handshake negotiated.
    pub fn version(&self) -> Option<rustls::ProtocolVersion> {
        self.tls.conn.protocol_version()
    }

    /// Set the socket's read timeout.
    pub fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.tls.sock.set_read_timeout(d)
    }

    /// The socket the session runs over.
    pub fn get_ref(&self) -> &TcpStream {
        &self.tls.sock
    }
}

impl Read for ServerStream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.tls.read(out)
    }
}

impl Write for ServerStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tls.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tls.flush()
    }
}

// ─── Connecting ─────────────────────────────────────────────────────────────

/// A TLS session with the server at `addr`, which must present a
/// certificate [`pki`] issued for the address connected to (or the name
/// given), the handshake completed before it returns. A server that does
/// not speak TLS is refused as "the peer at … did not complete a TLS
/// handshake".
pub fn stream(addr: impl Peer) -> io::Result<Stream> {
    stream_with(addr, pki().client_config())
}

/// [`stream`], with the client configuration `cfg`: another authority's, or
/// one presenting a client certificate.
pub fn stream_with(addr: impl Peer, cfg: Arc<ClientConfig>) -> io::Result<Stream> {
    let (addrs, name) = addr.peer()?;
    let sock = tcp(&addrs)?;
    eager(sock, cfg, name)
}

/// [`stream_with`] over `sock`, a connection already open on which nothing
/// has been said yet: for code outside the tests that watches a socket
/// before it speaks, as the benchmark's connection scale
/// (`engram_bench::tenancy::one_more`) watches one for the server's close.
/// Outside this crate's own tests, a test does not open the socket itself:
/// `cargo xtask hygiene` counts a test's `TcpStream::connect` as a raw
/// socket, whatever it is handed to.
/// `peer` is where the server is and the name its certificate must carry,
/// as for [`stream`]; a socket connected anywhere else is refused by name,
/// before its handshake is begun. The handshake is completed before it
/// returns, under [`HANDSHAKE_TIMEOUT`], and the socket keeps the timeouts
/// its opener set.
pub fn stream_over(sock: TcpStream, peer: impl Peer, cfg: Arc<ClientConfig>) -> io::Result<Stream> {
    let (addrs, name) = peer.peer()?;
    let at = sock.peer_addr()?;
    if !addrs.contains(&at) {
        let named: Vec<String> = addrs.iter().map(ToString::to_string).collect();
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "the socket is connected to {at}, not to the peer it was handed ({}): its handshake was not begun",
                named.join(", ")
            ),
        ));
    }
    eager(sock, cfg, name)
}

/// [`stream`] from a socket bound to `source` before it connects: a second
/// loopback address (127.0.0.2, say), so the server sees the connection come
/// from there. `None` where the platform will not bind `source`, or connect
/// from it — no loopback alias — so the caller can leave out what needs it;
/// an error is the handshake's.
pub fn stream_from(addr: SocketAddr, source: IpAddr) -> Option<io::Result<Stream>> {
    stream_from_with(addr, source, pki().client_config())
}

/// [`stream_from`], with the client configuration `cfg`.
pub fn stream_from_with(addr: SocketAddr, source: IpAddr, cfg: Arc<ClientConfig>) -> Option<io::Result<Stream>> {
    let sock = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .ok()?;
    sock.bind(&SocketAddr::new(source, 0).into()).ok()?;
    sock.connect(&addr.into()).ok()?;
    Some(eager(TcpStream::from(sock), cfg, ServerName::IpAddress(addr.ip().into())))
}

fn tcp(addrs: &[SocketAddr]) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::InvalidInput, "no address to connect to");
    for addr in addrs {
        match TcpStream::connect(addr) {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// The handshake on `sock`, completed before it returns.
fn eager(sock: TcpStream, cfg: Arc<ClientConfig>, name: ServerName<'static>) -> io::Result<Stream> {
    let addr = sock.peer_addr()?;
    let mut conn = ClientConnection::new(cfg, name).map_err(io::Error::other)?;
    handshake_on(&mut conn, &sock).map_err(|cause| {
        io::Error::new(
            cause.kind(),
            format!("the peer at {addr} did not complete a TLS handshake: {cause}"),
        )
    })?;
    HANDSHAKES.fetch_add(1, Ordering::Relaxed);
    Ok(Stream {
        tls: StreamOwned::new(conn, sock),
        ahead: Vec::new(),
    })
}

/// Drive `conn`'s handshake to its end under [`HANDSHAKE_TIMEOUT`]:
/// `complete_io` runs until the connection is no longer handshaking, or
/// fails. The socket's timeouts are put back after: a new socket's are
/// none, as a plain connection's are, and one [`stream_over`] is handed
/// keeps those its opener set.
fn handshake_on(conn: &mut ClientConnection, mut sock: &TcpStream) -> io::Result<()> {
    let (read, write) = (sock.read_timeout()?, sock.write_timeout()?);
    sock.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    sock.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    conn.complete_io(&mut sock)?;
    sock.set_read_timeout(read)?;
    sock.set_write_timeout(write)
}

/// A handshake that must fail, and why it did: `Err` with the refusal, and
/// the socket it was tried on to wait for the server's close; `Ok` if it
/// completed. Under TLS 1.3 a client's handshake completes before the server
/// has verified its certificate, so a server's refusal of one comes on the
/// first read.
pub fn handshake(addr: impl Peer, cfg: Arc<ClientConfig>) -> Result<Stream, Refusal> {
    let (addrs, name) = addr.peer().map_err(Refusal::unreachable)?;
    let sock = tcp(&addrs).map_err(Refusal::unreachable)?;
    let mut conn = ClientConnection::new(cfg, name).map_err(|e| Refusal {
        kind: Refused::Rejected(e),
        sock: None,
    })?;
    match handshake_on(&mut conn, &sock) {
        Ok(()) => {
            HANDSHAKES.fetch_add(1, Ordering::Relaxed);
            Ok(Stream {
                tls: StreamOwned::new(conn, sock),
                ahead: Vec::new(),
            })
        }
        Err(e) => Err(Refusal {
            kind: Refused::of(&e),
            sock: Some(sock),
        }),
    }
}

/// Why a handshake did not complete, with the socket it was tried on.
pub struct Refusal {
    /// What ended it.
    pub kind: Refused,
    sock: Option<TcpStream>,
}

/// What ended a handshake that did not complete.
#[derive(Debug)]
pub enum Refused {
    /// The server sent this alert.
    Alert(rustls::AlertDescription),
    /// This client refused the server — its certificate did not verify
    /// against the authority or did not carry the name, or what it sent was
    /// not TLS — and said so with an alert.
    Rejected(rustls::Error),
    /// The server closed the connection, or reset it, first.
    Closed,
    /// The server answered nothing within [`HANDSHAKE_TIMEOUT`].
    TimedOut,
    /// No connection was made.
    Unreachable(io::Error),
}

impl Refused {
    fn of(e: &io::Error) -> Refused {
        if let Some(tls) = e.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>()) {
            return match tls {
                rustls::Error::AlertReceived(alert) => Refused::Alert(*alert),
                other => Refused::Rejected(other.clone()),
            };
        }
        match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Refused::TimedOut,
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe => Refused::Closed,
            kind => Refused::Unreachable(io::Error::new(kind, e.to_string())),
        }
    }
}

impl Refusal {
    fn unreachable(e: io::Error) -> Refusal {
        Refusal {
            kind: Refused::Unreachable(e),
            sock: None,
        }
    }

    /// Whether the server closes the connection, sending nothing more for
    /// `within` before it does. `true` when there was no connection to
    /// close.
    pub fn closed_within(self, within: Duration) -> bool {
        let Some(mut sock) = self.sock else {
            return true;
        };
        if sock.set_read_timeout(Some(within)).is_err() {
            return true;
        }
        socket_closed(&mut sock)
    }
}

impl fmt::Debug for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Refusal").field("kind", &self.kind).finish_non_exhaustive()
    }
}

impl std::error::Error for Refusal {}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            Refused::Alert(a) => write!(f, "the server refused the handshake with the alert {a:?}"),
            Refused::Rejected(e) => write!(f, "the client refused the server: {e}"),
            Refused::Closed => f.write_str("the server closed the connection before the handshake completed"),
            Refused::TimedOut => write!(f, "the server did not answer the handshake within {HANDSHAKE_TIMEOUT:?}"),
            Refused::Unreachable(e) => write!(f, "no connection: {e}"),
        }
    }
}

/// Whether nothing accepts a connection at `addr` within `within`: a
/// listener closed, its port released.
pub fn nothing_listens_at(addr: SocketAddr, within: Duration) -> bool {
    TcpStream::connect_timeout(&addr, within).is_err()
}

/// The handshakes this process's clients completed, to set beside the
/// server's own count (`engram_server::counters::TLS_HANDSHAKES`).
pub fn handshakes() -> u64 {
    HANDSHAKES.load(Ordering::Relaxed)
}

// ─── Bolt clients ───────────────────────────────────────────────────────────

/// `Client::connect` over TLS: a session with the server at `addr`, logged
/// on with scheme `none`.
pub fn connect(addr: impl Peer) -> io::Result<Client> {
    connect_as(addr, Logon::None)
}

/// `Client::connect_as` over TLS: a session logged on as `logon` says.
pub fn connect_as(addr: impl Peer, logon: Logon<'_>) -> io::Result<Client> {
    connect_with(addr, pki().client_config(), logon)
}

/// `Client::connect_with_credentials` over TLS: a session logged on as
/// `principal` with `password`.
pub fn connect_with_credentials(addr: impl Peer, principal: &str, password: &str) -> io::Result<Client> {
    connect_as(addr, Logon::Basic { principal, password })
}

/// `Client::over_in` over TLS: a session bound to `namespace` of the realm
/// its LOGON proves.
pub fn connect_in(addr: impl Peer, logon: Logon<'_>, namespace: u32) -> io::Result<Client> {
    let s = stream(addr)?;
    s.set_nodelay(true)?;
    Client::over_in(s, logon, namespace)
}

/// [`connect_as`] with the client configuration `cfg`: one presenting a
/// client certificate, for mutual TLS.
pub fn connect_with(addr: impl Peer, cfg: Arc<ClientConfig>, logon: Logon<'_>) -> io::Result<Client> {
    let s = stream_with(addr, cfg)?;
    s.set_nodelay(true)?;
    Client::over(s, logon)
}

/// [`connect_as`], and what its handshake negotiated: the proof a session is
/// TLS, for a test that asserts it.
pub fn connect_checked(addr: impl Peer, logon: Logon<'_>) -> io::Result<(Client, Negotiated)> {
    let s = stream(addr)?;
    s.set_nodelay(true)?;
    let negotiated = s.negotiated();
    Ok((Client::over(s, logon)?, negotiated))
}
