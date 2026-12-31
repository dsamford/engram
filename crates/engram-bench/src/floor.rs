//! The Bolt floor's arms: servers this process boots, configured as a secured
//! deployment is, so that one binary can time the same statement on a server
//! with a mechanism and on the same server without it (`boltfloor --ab`).
//!
//! # Why the servers are booted here
//!
//! The security milestone's budgets (§8.1: P7 TLS, P12 bookmarks; the
//! remediation plan's M26, M40 and RP11) are measured as same-binary A/Bs:
//! both arms in one build, rounds interleaved, medians with their ranges, and
//! each round PROVED to have run the arm it is quoted for, by a counter that
//! fired in that arm and not in the other. `boltfloor` measured only servers
//! it was pointed at, which let it in with scheme `none`: a secured server's
//! per-statement costs were never on its floor, and the counters that would
//! tell its arms apart are the server process's own. So each arm here is a
//! server booted in this process ([`engram_server::host::Host`]) on loopback
//! — the clients reach it over a real socket, as a driver does — and the
//! counters are read beside it, as `libfloor` reads its database's.
//!
//! # Over TLS, as a deployment serves
//!
//! Every arm serves Bolt over TLS, as production does, presenting the server
//! certificate of the tests' authority (`engram_test_tls::pki`, minted per
//! process, so no key is checked in), and its clients verify it: a pair that
//! prices another mechanism prices it on the transport a deployment runs.
//! The one arm in the clear is [`ArmSpec::PLAINTEXT`], the secured arm
//! without TLS, which the `tls` pair (P7) prices TLS against. An arm's graphs
//! are seeded, and its column encrypted, by sessions in process
//! ([`Host::connect`]), which cross no socket: the sessions that do are the
//! ones a round times, and the check that each tenant's sessions over the
//! arm's transport find its own realm alone.
//!
//! # A round is quoted only if its arm fired
//!
//! Every round checks, for the arm it ran on:
//!
//! - an authenticated arm began every statement under its principal
//!   ([`engram_bolt::counters::STATEMENTS_BEGUN_AS_A_PRINCIPAL`] rose by one
//!   per statement), and an arm with authentication off began none so;
//! - a TLS arm completed one handshake per client
//!   ([`engram_server::counters::TLS_HANDSHAKES`]), and a plaintext arm none;
//! - an authenticated arm handed every statement a sealed bookmark, and the
//!   arm whose bookmarks are withheld handed out none (counted by the client,
//!   from what each statement's summary carried);
//! - nothing failed.
//!
//! The mechanisms no round can see are proved by a probe before anything is
//! timed: a statement start in the realm bound to a remote key manager
//! resolves its keys there and nowhere else (the store's and the key ring's
//! counters, read under a trace of the store's own resolve), an encrypted
//! column's values are decrypted where it is encrypted and not where it is
//! plain (the engine's counters, read from the server's trace of one marked
//! statement), a result past the allowance is refused, by the allowance's
//! own error, where there is one and answered where there is none, and each
//! tenant's write seals its values at rest where there is a keystore and
//! seals none where there is not, while its read of what it seeded, from a
//! paged store's segment files, opens values at rest where there is a
//! keystore and none where there is not (the store's counters, from the same
//! trace).
//! A probe that does not come out as its arm says refuses the whole pair: a
//! run that cannot tell its arms apart proves nothing about them.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_bolt::client::{Client, Logon};
use engram_crypto::{Custodian, KeyError, KeyId, KeyMaterial, KeyRng, LocalCustodian, SystemKeyRng, WrappedKey};
use engram_key::{Namespace, Realm};
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_server::ServerConfig;
use engram_store::{AtRest, Store};

// ─── Shapes ─────────────────────────────────────────────────────────────────

/// One statement shape to time.
#[derive(Debug, Clone, Copy)]
pub struct Shape {
    /// What the report calls it.
    pub name: &'static str,
    /// `{}` is replaced by a per-statement sequence number — see [`render`].
    pub template: &'static str,
    /// Whether it writes: a write's summary is a commit's.
    pub writes: bool,
}

/// The shapes the floor's pairs time, from the protocol floor up.
pub const SHAPES: &[Shape] = &[
    Shape {
        name: "return-1",
        template: "RETURN 1",
        writes: false,
    },
    Shape {
        name: "point-read",
        template: "MATCH (p:Person {id: {}}) RETURN p.firstName, p.lastName",
        writes: false,
    },
    // A point read of the whole node, which is gathered from its record on
    // every statement: a label's property columns, which the engine builds
    // and keeps in memory for a label of up to 4,096 members once one read
    // needs them, answer `point-read` above from memory after its first.
    Shape {
        name: "node-read",
        template: "MATCH (p:Person {id: {}}) RETURN p",
        writes: false,
    },
    Shape {
        name: "node-create",
        template: "MATCH (p:Person {id: {}}) \
                   CREATE (m:Message:Comment {id: {}, creationDate: 1400000000000, \
                   content: 'stress', length: 6})-[:HAS_CREATOR]->(p)",
        writes: true,
    },
    // A streaming read whose PULL reply stays under the 64 KiB a reply is
    // written in one piece below (about 22 KiB on the wire)...
    Shape {
        name: "stream-under-64k",
        template: "UNWIND range(1, 1000) AS i RETURN i, 'floor-stream' AS s",
        writes: false,
    },
    // ...and one well past it (about 360 KiB): the reply a TLS writer feeds
    // the TLS state in 64 KiB pieces, and whose last byte goes alone.
    Shape {
        name: "stream-over-64k",
        template: "UNWIND range(1, 16000) AS i RETURN i, 'floor-stream' AS s",
        writes: false,
    },
];

/// The shape named `name`.
pub fn shape(name: &str) -> Option<&'static Shape> {
    SHAPES.iter().find(|s| s.name == name)
}

/// Plain textual substitution, not `format!`: the templates are Cypher, whose
/// maps are written with the braces a format string would eat. The first
/// `{}` is an existing person (`seq` within `space`), the second a fresh id,
/// disjoint per client and per round so no two writers mint the same one.
pub fn render(t: &str, seq: u64, space: u64, cid: usize, round: usize) -> String {
    let anchor = seq % space.max(1);
    let fresh = ((round as u64) << 52) | ((cid as u64) << 40) | seq;
    if t.matches("{}").count() >= 2 {
        t.replacen("{}", &anchor.to_string(), 1)
            .replacen("{}", &fresh.to_string(), 1)
    } else {
        t.replace("{}", &anchor.to_string())
    }
}

// ─── Reaching a server ──────────────────────────────────────────────────────

/// How a floor client logs on.
#[derive(Clone)]
pub enum Login {
    /// Scheme `none`.
    None,
    /// Scheme `basic`, as a local account.
    Basic {
        /// The account.
        principal: String,
        /// Its password.
        password: String,
    },
}

impl Login {
    fn logon(&self) -> Logon<'_> {
        match self {
            Login::None => Logon::None,
            Login::Basic { principal, password } => Logon::Basic { principal, password },
        }
    }
}

/// Where a floor's clients connect, how, and as whom.
#[derive(Clone)]
pub struct Target {
    /// The server's Bolt address.
    pub addr: String,
    /// TLS: the client configuration, which verifies the server's
    /// certificate against the one authority it trusts, and the name the
    /// certificate must carry; `None` is plaintext.
    pub tls: Option<(Arc<rustls::ClientConfig>, String)>,
    /// Client `cid` logs on as `logins[cid % logins.len()]`: two tenants'
    /// accounts alternate. Empty is scheme `none` for every client.
    pub logins: Vec<Login>,
}

/// An in-process connection to an arm's database as a client's transport:
/// what the client writes goes to its session, and what it reads is the
/// session's replies, in order. It crosses no socket, so it keeps the local
/// privileges in every profile (decision D11): an arm's administrator
/// administers over it, where a plaintext socket from loopback is refused
/// outside the development profile — and the arm's configuration stays the
/// one it times. Seeding goes over it too, so no session the arm does not
/// time crosses its socket.
struct InProcess {
    conn: engram_server::host::Connection,
    reply: Vec<u8>,
    at: usize,
}

impl Read for InProcess {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.at == self.reply.len() {
            self.reply = self
                .conn
                .recv()
                .map_err(|e| io::Error::other(format!("the in-process connection: {e}")))?;
            self.at = 0;
        }
        let n = buf.len().min(self.reply.len() - self.at);
        buf[..n].copy_from_slice(&self.reply[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

impl Write for InProcess {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.conn
            .send(buf.to_vec())
            .map_err(|e| io::Error::other(format!("the in-process connection: {e}")))?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Target {
    /// Open client `cid`'s connection and log it on, its reads buffered as
    /// a driver's are, on plaintext and TLS alike. An error — the socket, the
    /// TLS handshake, or a refused LOGON — means nothing may be timed.
    pub fn connect(&self, cid: usize) -> io::Result<Client> {
        self.open(cid, None)
    }

    /// [`Target::connect`], the session bound to `namespace` of the realm
    /// its account logs on into, rather than to the server's default one.
    pub fn connect_in(&self, cid: usize, namespace: u32) -> io::Result<Client> {
        self.open(cid, Some(namespace))
    }

    /// [`Target::connect`] over `sock`, a connection to the server already
    /// open on which nothing has been said yet.
    pub fn connect_over(&self, sock: TcpStream, cid: usize) -> io::Result<Client> {
        self.open_over(sock, cid, None)
    }

    /// The account client `cid` logs on as.
    fn login(&self, cid: usize) -> Login {
        if self.logins.is_empty() {
            Login::None
        } else {
            self.logins[cid % self.logins.len()].clone()
        }
    }

    fn open(&self, cid: usize, namespace: Option<u32>) -> io::Result<Client> {
        let Some((cfg, name)) = &self.tls else {
            return self.open_over(TcpStream::connect(&self.addr)?, cid, namespace);
        };
        // Through the tests' TLS harness: the handshake is completed, and the
        // certificate's chain and name verified, before anything Bolt is
        // said, so a session handed back is a TLS session.
        let mut last = io::Error::new(io::ErrorKind::InvalidInput, format!("{}: no address to connect to", self.addr));
        for addr in self.addr.to_socket_addrs()? {
            match engram_test_tls::stream_with((addr, name.as_str()), Arc::clone(cfg)) {
                Ok(s) => {
                    s.set_nodelay(true).ok();
                    return self.hello(s, cid, namespace);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Over a socket already open: [`one_more`](crate::tenancy::one_more)'s.
    /// A TLS session over it is begun through the tests' harness too
    /// ([`engram_test_tls::stream_over`]), as [`Target::connect`]'s are: its
    /// handshake completed, and the certificate's chain and name verified,
    /// before anything Bolt is said. The harness is handed the addresses
    /// this target's own address resolves to, not the socket's peer, so a
    /// socket open to any other server is refused by name before its
    /// handshake is begun.
    fn open_over(&self, sock: TcpStream, cid: usize, namespace: Option<u32>) -> io::Result<Client> {
        sock.set_nodelay(true).ok();
        match &self.tls {
            None => self.hello(sock, cid, namespace),
            Some((cfg, name)) => {
                let server: Vec<SocketAddr> = self.addr.to_socket_addrs()?.collect();
                let s = engram_test_tls::stream_over(sock, (server.as_slice(), name.as_str()), Arc::clone(cfg))?;
                self.hello(s, cid, namespace)
            }
        }
    }

    /// Log client `cid` on over `s`. The client buffers its reads itself, as
    /// a driver does: a plaintext arm's streaming read, unbuffered, paid
    /// three system calls a record and read as SLOWER than TLS (by a fifth, on a
    /// thousand-row read); buffered alike, the arms differ in the server's
    /// transport alone.
    fn hello<S: Read + Write + Send + 'static>(&self, s: S, cid: usize, namespace: Option<u32>) -> io::Result<Client> {
        let login = self.login(cid);
        match namespace {
            None => Client::over(s, login.logon()),
            Some(ns) => Client::over_in(s, login.logon(), ns),
        }
    }
}

/// A session on `host` in process, logged on as `logon` and bound to
/// `namespace` of its realm when one is given: the seeding and the
/// administration of a server this crate boots, which cross no socket.
pub(crate) fn in_process(host: &Host, logon: Logon<'_>, namespace: Option<u32>) -> Result<Client, String> {
    let conn = host.connect().map_err(|e| format!("an in-process connection: {e}"))?;
    let s = InProcess { conn, reply: Vec::new(), at: 0 };
    match namespace {
        None => Client::over(s, logon),
        Some(ns) => Client::over_in(s, logon, ns),
    }
    .map_err(|e| e.to_string())
}

/// The flags that say how a harness's clients reach a server it did not
/// boot, and log on, each taking one value: `--auth basic:<user>:<password-file>`
/// (given once for each account the clients take in turn), `--user NAME
/// --password-file PATH` (one more account), `--tls <ca.pem>` (TLS, trusting
/// the authority in that file), `--tls-name <name>` (the name its
/// certificate must carry, `localhost` by default), and `--tls-client-cert
/// <cert.pem>` with `--tls-client-key <key.pem>` (the client certificate,
/// and its key, a TLS session presents to a server that asks for one: mutual
/// TLS). `boltfloor`, `lsqb`, `snbload`, `harness`, `snbparams` and `cq` read
/// them alike ([`target_from_args`]).
pub const TARGET_FLAGS: &[&str] =
    &["--auth", "--user", "--password-file", "--tls", "--tls-name", "--tls-client-cert", "--tls-client-key"];

/// The value after the flag `name` in `argv`, wherever it is, or `None` when
/// `name` is not given. `name` given as the last argument, with no value
/// after it, is refused by name, `takes` saying what its value is. Read as
/// not given, a flag given last ran what the run did not ask for, without a
/// word: `--tls` reached the server in plaintext, `--tls-name` checked the
/// name `localhost`, and an option took its default (ledger L-1848).
pub fn flag_value(argv: &[String], name: &str, takes: &str) -> Result<Option<String>, String> {
    match argv.iter().position(|a| a == name) {
        None => Ok(None),
        Some(i) => argv
            .get(i + 1)
            .cloned()
            .map(Some)
            .ok_or_else(|| format!("{name} takes {takes}, and was given none")),
    }
}

/// The server at `addr`, and how a harness's clients reach it and log on, as
/// `argv`'s [`TARGET_FLAGS`] say. A password is read from its file, never
/// from the command line, where every process on the host could read it.
/// With none of them, plaintext and scheme `none`.
///
/// They fail closed, refused by name before anything is sent: a password
/// login without `--tls` to a server off this host ([`on_this_host`]), whose
/// LOGON would carry the password across the network in the clear; a
/// `--tls-name` without `--tls`, a certificate name nothing would check; a
/// client certificate without its key, or without `--tls`, which no
/// handshake could present; and any of them given last with no value
/// ([`flag_value`]).
pub fn target_from_args(addr: &str, argv: &[String]) -> Result<Target, String> {
    const AUTH: &str = "--auth takes basic:<user>:<password-file>";
    let mut logins = Vec::new();
    for (i, a) in argv.iter().enumerate() {
        if a != "--auth" {
            continue;
        }
        let spec = argv.get(i + 1).ok_or_else(|| format!("{AUTH}, and was given none"))?;
        let (user, file) = spec.strip_prefix("basic:").and_then(|r| r.split_once(':')).ok_or(AUTH)?;
        let password =
            std::fs::read_to_string(file).map_err(|e| format!("--auth: the password file {file}: {e}"))?;
        logins.push(Login::Basic {
            principal: user.to_string(),
            password: password.trim_end_matches(['\r', '\n']).to_string(),
        });
    }
    // `--user NAME --password-file PATH`: one more account, its password the
    // file's first line.
    match (
        flag_value(argv, "--user", "the account's name")?,
        flag_value(argv, "--password-file", "the file whose first line is the account's password")?,
    ) {
        (None, None) => {}
        (Some(user), Some(file)) => {
            let text = std::fs::read_to_string(&file).map_err(|e| format!("--password-file {file}: {e}"))?;
            logins.push(Login::Basic {
                principal: user,
                password: text.lines().next().unwrap_or("").to_string(),
            });
        }
        _ => return Err("--user and --password-file go together".to_string()),
    }
    let client = match (
        flag_value(argv, "--tls-client-cert", "<cert.pem>, the client certificate a TLS session presents")?,
        flag_value(argv, "--tls-client-key", "<key.pem>, the client certificate's key")?,
    ) {
        (None, None) => None,
        (Some(cert), Some(key)) => Some((cert, key)),
        _ => {
            return Err("--tls-client-cert and --tls-client-key go together: a client certificate is presented with \
                        its key, and either alone presents nothing"
                .into());
        }
    };
    let tls = match flag_value(argv, "--tls", "<ca.pem>, the authority the server's certificate is checked against")? {
        None => None,
        Some(ca) => {
            let pem = std::fs::read_to_string(&ca).map_err(|e| format!("--tls: {ca}: {e}"))?;
            let name = flag_value(argv, "--tls-name", "the name the server's certificate must carry")?
                .unwrap_or_else(|| "localhost".to_string());
            let presented = match &client {
                None => None,
                Some((cert, key)) => Some(client_certificate(cert, key)?),
            };
            Some((tls_presenting(&pem, presented)?, name))
        }
    };
    if tls.is_none() {
        if argv.iter().any(|a| a == "--tls-name") {
            return Err("--tls-name without --tls is refused: it names the certificate a TLS session checks, and \
                        without --tls <ca.pem> there is no session to check it"
                .into());
        }
        if client.is_some() {
            return Err("a client certificate without --tls is refused: it is presented in a TLS handshake, and \
                        without --tls <ca.pem> there is none to present it in"
                .into());
        }
        if !logins.is_empty() && !on_this_host(addr) {
            return Err(format!(
                "a password login to {addr} without --tls is refused: its LOGON would carry the password across the \
                 network in the clear. Give --tls <ca.pem>, or reach a server on this host"
            ));
        }
    }
    Ok(Target {
        addr: addr.to_string(),
        tls,
        logins,
    })
}

/// Whether `addr` names this host: a loopback address, or the name
/// `localhost`. Any other name is not looked up, and is taken as another
/// host's: what it resolves to here is not what it must resolve to.
pub fn on_this_host(addr: &str) -> bool {
    if let Ok(a) = addr.parse::<SocketAddr>() {
        return a.ip().is_loopback();
    }
    addr.rsplit_once(':').is_some_and(|(host, _)| host.eq_ignore_ascii_case("localhost"))
}

/// What [`mint_tls`] writes for one run.
#[derive(Debug, Clone)]
pub struct RunAuthority {
    /// The CA certificate, and the server certificate it issued with its key.
    pub server: engram_test_tls::ServerFiles,
    /// A client certificate it issued, PEM: what a client presents to a
    /// server whose `[tls]` asks for certificates of this authority
    /// (`client_ca` naming its `ca.pem`).
    pub client_certificate: PathBuf,
    /// That certificate's private key, PEM.
    pub client_key: PathBuf,
}

/// The files [`mint_tls`] writes, by name.
const RUN_AUTHORITY_FILES: [&str; 5] = ["ca.pem", "server.pem", "server.key", "client.pem", "client.key"];

/// An authority made for one run, the server certificate it issued for
/// `localhost`, `127.0.0.1` and `::1`, and a client certificate it issued,
/// written to `dir` as `ca.pem`, `server.pem` and `server.key`, and
/// `client.pem` and `client.key`: what a server this crate did not boot is
/// given under `[tls]` for a run over loopback (`boltfloor --mint-tls`,
/// `measurements/pod/v12-sf1.sh`), and what the run's clients trust with
/// `--tls <dir>/ca.pem`; a server whose `[tls]` also takes that `ca.pem` as
/// its `client_ca` asks for the client certificate, which the clients present
/// with `--tls-client-cert` and `--tls-client-key` (mutual TLS,
/// `measurements/pod/v12-newest.sh`'s `mtls` step). Nothing is checked in,
/// and no file is overwritten: a `dir` that already holds one of them is
/// refused, so a run never serves an authority another run left.
pub fn mint_tls(dir: &Path) -> Result<RunAuthority, String> {
    for name in RUN_AUTHORITY_FILES {
        if dir.join(name).exists() {
            return Err(format!("{} exists: a run mints its own authority, and never takes another's", dir.join(name).display()));
        }
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let authority = engram_test_tls::Authority::new("engram bench run authority");
    let server = authority.write_server_files(dir);
    let client = authority.client_identity("engram bench run client", None, 1);
    let (client_certificate, client_key) = (dir.join("client.pem"), dir.join("client.key"));
    for (path, pem) in [(&client_certificate, &client.cert_pem), (&client_key, &client.key_pem)] {
        std::fs::write(path, pem).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(RunAuthority {
        server,
        client_certificate,
        client_key,
    })
}

/// A TLS client configuration that trusts the certificates in `ca_pem`, and
/// nothing else: for a server this process did not boot (`boltfloor --tls`,
/// `tenancy --hold`). Resumption is off, as the tests' harness has it, so
/// every connection is a full handshake that verifies the server's chain.
pub fn tls_trusting(ca_pem: &str) -> Result<Arc<rustls::ClientConfig>, String> {
    tls_presenting(ca_pem, None)
}

/// A client certificate's chain and its key, read from the PEM files `cert`
/// and `key` (`--tls-client-cert`, `--tls-client-key`); refused by name when
/// either holds none.
fn client_certificate(
    cert: &str,
    key: &str,
) -> Result<(Vec<rustls::pki_types::CertificateDer<'static>>, rustls::pki_types::PrivateKeyDer<'static>), String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let pem = std::fs::read(cert).map_err(|e| format!("--tls-client-cert: {cert}: {e}"))?;
    let chain = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("--tls-client-cert: {cert}: {e}"))?;
    if chain.is_empty() {
        return Err(format!("--tls-client-cert: {cert} holds no certificate"));
    }
    let pem = std::fs::read(key).map_err(|e| format!("--tls-client-key: {key}: {e}"))?;
    let key = PrivateKeyDer::from_pem_slice(&pem).map_err(|e| format!("--tls-client-key: {key} holds no private key: {e}"))?;
    Ok((chain, key))
}

/// [`tls_trusting`], presenting `client`'s certificate chain and key to a
/// server that asks for one (mutual TLS), or none.
fn tls_presenting(
    ca_pem: &str,
    client: Option<(Vec<rustls::pki_types::CertificateDer<'static>>, rustls::pki_types::PrivateKeyDer<'static>)>,
) -> Result<Arc<rustls::ClientConfig>, String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots
            .add(c.map_err(|e| format!("the CA certificate: {e}"))?)
            .map_err(|e| format!("the CA certificate: {e}"))?;
    }
    if roots.is_empty() {
        return Err("the CA file holds no certificate".into());
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS: {e}"))?
        .with_root_certificates(roots);
    let mut cfg = match client {
        None => builder.with_no_client_auth(),
        Some((chain, key)) => builder
            .with_client_auth_cert(chain, key)
            .map_err(|e| format!("the client certificate and its key: {e}"))?,
    };
    cfg.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(cfg))
}

/// Whether `target`'s TLS sessions present a client certificate.
pub fn presents_a_client_certificate(target: &Target) -> bool {
    target.tls.as_ref().is_some_and(|(cfg, _)| cfg.client_auth_cert_resolver.has_certs())
}

// ─── One round ──────────────────────────────────────────────────────────────

/// What one round of one shape did, and what it proved about its arm.
#[derive(Debug, Clone, Default)]
pub struct Round {
    /// Statements completed inside the timed window.
    pub ops: u64,
    /// Statements that failed; a client stops at its first.
    pub errors: u64,
    /// The first failure's words.
    pub first_error: Option<String>,
    /// The timed window, in seconds.
    pub elapsed: f64,
    /// [`engram_bolt::counters::STATEMENTS_BEGUN_AS_A_PRINCIPAL`] across the
    /// round, connections included.
    pub begun_as_principal: u64,
    /// [`engram_server::counters::TLS_HANDSHAKES`] across the round.
    pub tls_handshakes: u64,
    /// Statements whose summary carried a sealed bookmark.
    pub sealed_bookmarks: u64,
    /// Statements whose summary carried no bookmark, or an empty one.
    pub no_bookmark: u64,
    /// [`engram_server::counters::TURNS_HANDED_TO_THEIR_WORKER`] and
    /// [`engram_server::counters::TURNS_HANDED_TO_THEIR_PARKED_WORKER`]
    /// across the round: turns handed past the dispatch's queue to the
    /// worker that served the session last.
    pub handed_past_the_queue: u64,
}

impl Round {
    /// Statements per second, across every client.
    pub fn ops_per_s(&self) -> f64 {
        if self.elapsed > 0.0 {
            self.ops as f64 / self.elapsed
        } else {
            0.0
        }
    }
}

/// The turns the process's servers have handed past their dispatch's queue
/// to the worker that served the session last, idle or parked.
fn handed_past_the_queue() -> u64 {
    engram_server::counters::TURNS_HANDED_TO_THEIR_WORKER.load(Ordering::Relaxed)
        + engram_server::counters::TURNS_HANDED_TO_THEIR_PARKED_WORKER.load(Ordering::Relaxed)
}

/// Run `shape` from `clients` connections to `target` for `secs`, each
/// connection made and logged on, one at a time, before the clock starts. A
/// connection that cannot be made or logged on refuses the round: an `Err`,
/// with nothing timed.
pub fn round(target: &Target, shape: &Shape, clients: usize, secs: f64, round_no: usize, space: u64) -> Result<Round, String> {
    let begun0 = engram_bolt::counters::STATEMENTS_BEGUN_AS_A_PRINCIPAL.load(Ordering::Relaxed);
    let handshakes0 = engram_server::counters::TLS_HANDSHAKES.load(Ordering::Relaxed);
    let handed0 = handed_past_the_queue();
    let stop = Arc::new(AtomicBool::new(false));
    let go = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicU64::new(0));
    let refused: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    // One connection at a time: a server holds each source to a few
    // connections that have not authenticated yet (`[auth]
    // unauthenticated_per_source`, 8 by default, which an arm keeps as a
    // deployment does), and every client here comes from one address, so
    // made at once the ninth was refused while the first eight were still
    // handshaking. Each is made and logged on before the next begins.
    let connecting = Arc::new(Mutex::new(()));
    let mut hs = Vec::new();
    for cid in 0..clients {
        let (stop, go, ready, refused) = (Arc::clone(&stop), Arc::clone(&go), Arc::clone(&ready), Arc::clone(&refused));
        let connecting = Arc::clone(&connecting);
        let target = target.clone();
        let shape = *shape;
        hs.push(std::thread::spawn(move || -> Round {
            let mut out = Round::default();
            // Made BEFORE the clock starts: a per-statement connect would
            // make every shape a measurement of the handshake.
            let made = {
                let _one = connecting.lock().unwrap_or_else(|e| e.into_inner());
                target.connect(cid)
            };
            let mut c = match made {
                Ok(c) => Some(c),
                Err(e) => {
                    let mut slot = refused.lock().unwrap_or_else(|e| e.into_inner());
                    slot.get_or_insert_with(|| format!("client {cid} could not connect and log on: {e}"));
                    None
                }
            };
            ready.fetch_add(1, Ordering::Release);
            while !go.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            let Some(c) = c.as_mut() else { return out };
            let mut seq = (cid as u64) << 24;
            'run: while !stop.load(Ordering::Relaxed) {
                for _ in 0..8 {
                    seq += 1;
                    let q = render(shape.template, seq, space, cid, round_no);
                    match c.run(&q) {
                        Ok(_) => {
                            out.ops += 1;
                            match c.last_bookmark() {
                                Some(b) if !b.is_empty() && !b.starts_with("eg:") => out.sealed_bookmarks += 1,
                                Some("") | None => out.no_bookmark += 1,
                                Some(_) => {}
                            }
                        }
                        Err(e) => {
                            out.errors += 1;
                            out.first_error = Some(e.to_string());
                            break 'run;
                        }
                    }
                }
            }
            out
        }));
    }
    while ready.load(Ordering::Acquire) < clients as u64 {
        std::thread::yield_now();
    }
    let failed = refused.lock().unwrap_or_else(|e| e.into_inner()).take();
    if failed.is_some() {
        stop.store(true, Ordering::Relaxed);
    }
    let t0 = Instant::now();
    go.store(true, Ordering::Release);
    if failed.is_none() {
        std::thread::sleep(Duration::from_secs_f64(secs));
        stop.store(true, Ordering::Relaxed);
    }
    let mut total = Round::default();
    for h in hs {
        let r = h.join().map_err(|_| "a floor client panicked".to_string())?;
        total.ops += r.ops;
        total.errors += r.errors;
        total.sealed_bookmarks += r.sealed_bookmarks;
        total.no_bookmark += r.no_bookmark;
        if total.first_error.is_none() {
            total.first_error = r.first_error;
        }
    }
    total.elapsed = t0.elapsed().as_secs_f64();
    if let Some(why) = failed {
        return Err(format!("{why} — nothing was timed"));
    }
    total.begun_as_principal = engram_bolt::counters::STATEMENTS_BEGUN_AS_A_PRINCIPAL.load(Ordering::Relaxed) - begun0;
    total.tls_handshakes = engram_server::counters::TLS_HANDSHAKES.load(Ordering::Relaxed) - handshakes0;
    total.handed_past_the_queue = handed_past_the_queue() - handed0;
    Ok(total)
}

// ─── The arms ───────────────────────────────────────────────────────────────

/// How one arm's server is configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArmSpec {
    /// Two tenants' local accounts (realms 1 and 2) logging on with
    /// passwords; off is a server with authentication off, scheme `none`.
    pub auth: bool,
    /// Bolt over TLS, presenting the server certificate of the tests'
    /// authority (`engram_test_tls::pki`), which the arm's clients verify.
    /// Every arm serves it but [`ArmSpec::PLAINTEXT`].
    pub tls: bool,
    /// A keystore, and values sealed at rest under it.
    pub keys: bool,
    /// An audit trail, which is sealed under the keystore and so needs `keys`.
    pub audit: bool,
    /// Realm 2's keys bound to a stand-in for a remote key manager.
    pub remote_realm: bool,
    /// Realm 1's `Person.firstName` encrypted (RANDOMIZED), which its tenant
    /// may decrypt.
    pub encrypt_first_name: bool,
    /// `[limits] unpulled_results_mb`; `None` keeps the default.
    pub unpulled_results_mb: Option<u64>,
    /// Bookmarks withheld while this arm runs: the measurement switch
    /// [`engram_bolt::server::withhold_bookmarks_for_measurement`].
    pub withhold_bookmarks: bool,
    /// The store paged, as `engram-server --paged` runs it, and spilled once
    /// the tenants' graphs are seeded: what is read of them comes from
    /// segment files, where a store that seals holds its values sealed until
    /// a read opens the one it reads. A store held in memory keeps every
    /// value in the clear, and seals only what it logs.
    pub paged: bool,
    /// `realm_worker_reserve`: the reserve-based share of the engine workers
    /// (ledger L-1367), under which every turn is admitted by the dispatch's
    /// queue; `None` keeps the uniform share.
    pub worker_reserve: Option<usize>,
    /// `[audit] beacon_every`: the records after which the trail's next sync
    /// publishes a beacon, each one fsync of the beacons file; `None` keeps
    /// the default.
    pub audit_beacon_every: Option<u64>,
    /// `[audit] beacon_interval_secs`: how long the trail goes advanced
    /// before the clock publishes a beacon; `None` keeps the default minute.
    pub audit_beacon_interval_secs: Option<u64>,
    /// Mutual TLS: the server asks every client for a certificate the tests'
    /// authority issued and refuses a connection that presents none
    /// (`client_auth = "required"`), and the arm's clients present one
    /// ([`Arm::client_identity`]). Needs `tls`.
    pub client_certificates: bool,
}

impl ArmSpec {
    /// A server with authentication off, over TLS: scheme `none`, and
    /// sessions that carry no principal and hand out their bookmarks in the
    /// clear, as a server with no security does.
    pub const OPEN: ArmSpec = ArmSpec {
        auth: false,
        tls: true,
        keys: false,
        audit: false,
        remote_realm: false,
        encrypt_first_name: false,
        unpulled_results_mb: None,
        withhold_bookmarks: false,
        paged: false,
        worker_reserve: None,
        audit_beacon_every: None,
        audit_beacon_interval_secs: None,
        client_certificates: false,
    };

    /// Two tenants logging on with passwords, over TLS, no keystore.
    pub const SECURED: ArmSpec = ArmSpec {
        auth: true,
        ..ArmSpec::OPEN
    };

    /// The secured arm in the clear: what the `tls` pair (P7) prices TLS
    /// against, and the one arm here that serves without it.
    pub const PLAINTEXT: ArmSpec = ArmSpec {
        tls: false,
        ..ArmSpec::SECURED
    };

    /// The server it needs: the same spec with the process-wide switch left
    /// out, so two arms that differ only in it share one server.
    fn server(self) -> ArmSpec {
        ArmSpec {
            withhold_bookmarks: false,
            ..self
        }
    }
}

/// The two tenants of an authenticated arm: realm 1's and realm 2's.
pub const TENANTS: [(&str, Realm); 2] = [("alice", Realm(1)), ("bob", Realm(2))];
/// Realm 1's administrator, who encrypts its column.
const ADMIN: &str = "tad";
const PASSWORD: &str = "floor-password";

/// A key manager in another process, standing in for one: the keystore's
/// kind of custodian under a remote name, so the key ring treats the realm
/// bound to it as remote — its keys resolved at each statement's start, and
/// every other realm's starts paying for the check (remediation plan M26).
/// Its unwraps are counted.
pub struct StandIn {
    inner: LocalCustodian,
    unwraps: AtomicU64,
}

impl StandIn {
    fn new() -> Result<StandIn, String> {
        let rng = Arc::new(SystemKeyRng::new());
        let mut root = [0u8; 32];
        rng.fill(&mut root).map_err(|_| "the key generator is unavailable".to_string())?;
        Ok(StandIn {
            inner: LocalCustodian::new(vec![(1, root)], rng),
            unwraps: AtomicU64::new(0),
        })
    }

    /// How many keys it has unwrapped.
    pub fn unwraps(&self) -> u64 {
        self.unwraps.load(Ordering::Relaxed)
    }
}

impl Custodian for StandIn {
    fn name(&self) -> &str {
        "remote:boltfloor-stand-in"
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn is_remote(&self) -> bool {
        true
    }
    fn wrap(&self, id: KeyId, material: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        let mut w = self.inner.wrap(id, material)?;
        w.custodian = self.name().to_string();
        Ok(w)
    }
    fn unwrap(&self, id: KeyId, wrapped: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        self.unwraps.fetch_add(1, Ordering::Relaxed);
        self.inner.unwrap(id, wrapped)
    }
}

/// A scratch directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Result<Scratch, String> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "engram-boltfloor-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        for sub in ["secrets", "keys", "audit", "beacons", "paged"] {
            std::fs::create_dir_all(d.join(sub)).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        Ok(Scratch(d))
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A TOML literal string: no escaping, so a Windows path survives.
fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// The block cache of a paged arm's store. It holds blocks as they are on
/// disk, their values still sealed, so its size decides how often a read
/// goes to the file and never whether the read opens the value it reads.
pub(crate) const PAGED_CACHE_BYTES: usize = 8 << 20;

/// A paged store opened as `engram-server --paged` opens it, in `at`, with
/// the write-ahead log fronting its tail there: the store and the block
/// cache it reads through, which the server is handed so every spill
/// shares it.
pub(crate) fn open_paged(
    at: &Path,
    at_rest: Option<Arc<AtRest>>,
) -> Result<(Store, Arc<engram_store::paged::BlockCache>), String> {
    engram_graph::Graph::give_the_store_its_keys();
    Store::open_paged_dir_with_wal_with(at, PAGED_CACHE_BYTES, &at.join("engram.wal"), at_rest)
        .map_err(|e| format!("the paged directory {}: {e}", at.display()))
}

/// What a paged server's checkpoint does: seal what `store`'s tail holds,
/// write every segment still in memory to a segment file in `at`, and
/// checkpoint the write-ahead log behind them — so that every value a read
/// finds is read from a file's block. Returns the segments the store reads
/// from; refused where a version is still in the tail or a segment still in
/// memory afterwards.
pub(crate) fn spill(store: &Store, at: &Path, cache: &Arc<engram_store::paged::BlockCache>) -> Result<usize, String> {
    store.seal();
    let (_, below) = store
        .spill_sealed_into_reporting(at, cache)
        .map_err(|e| format!("the spill to {}: {e}", at.display()))?;
    if let Some(below) = below {
        match store.checkpoint_wal(below) {
            Ok(_) => {}
            // A boundary the log already dropped past — a maintenance spill
            // checkpointed it first — as the server's own checkpoint takes
            // it: nothing below it is left to drop.
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => {}
            Err(e) => return Err(format!("the write-ahead log's checkpoint below {below}: {e}")),
        }
    }
    let (tail, resident) = (store.tail_versions(), store.resident_segment_count());
    if tail > 0 || resident > 0 {
        return Err(format!(
            "{tail} version(s) in the tail and {resident} segment(s) in memory after the spill: a read would find \
             values in the clear"
        ));
    }
    Ok(store.segment_count())
}

/// One arm's server, booted in this process and served on loopback.
pub struct Arm {
    /// How it is configured.
    pub spec: ArmSpec,
    addr: SocketAddr,
    tls: Option<(Arc<rustls::ClientConfig>, String)>,
    at_rest: Option<Arc<AtRest>>,
    stand_in: Option<Arc<StandIn>>,
    /// A paged arm's directory and the block cache its store reads through.
    paged: Option<(PathBuf, Arc<engram_store::paged::BlockCache>)>,
    /// The certificate its clients present, on an arm whose server asks for
    /// one ([`ArmSpec::client_certificates`]).
    client: Option<engram_test_tls::ClientIdentity>,
    server: Option<ServerHandle>,
    host: Host,
    _dir: Scratch,
}

impl Arm {
    /// Boot a server as `spec` says, seeded with `people` persons in each
    /// tenant's graph (each knowing five others), and check that each
    /// tenant's sessions are in its own realm.
    pub fn boot(spec: ArmSpec, people: u64) -> Result<Arm, String> {
        let spec = spec.server();
        if spec.keys && !spec.auth {
            return Err("an arm with keys is a secured one: it needs `auth`".into());
        }
        if (spec.remote_realm || spec.encrypt_first_name || spec.audit) && !spec.keys {
            return Err("a remote realm, an encrypted column or an audit trail needs `keys`".into());
        }
        if spec.client_certificates && !spec.tls {
            return Err("an arm that asks its clients for certificates serves TLS: it needs `tls`".into());
        }
        let dir = Scratch::new(if spec.auth { "secured" } else { "open" })?;
        // TLS is configured by a security configuration, so an arm with
        // authentication off has one when it serves TLS: `[auth] mode =
        // "off"` and the authority's `[tls]`.
        let security = if spec.auth || spec.tls {
            let text = security_text(&dir, &spec)?;
            Some(engram_server::config::SecurityConfig::parse(&text).map_err(|e| format!("the arm's configuration: {e}"))?)
        } else {
            None
        };
        let mut at_rest = None;
        let mut stand_in = None;
        if let Some(keys) = security.as_ref().and_then(|s| s.keys.as_ref()) {
            let ring = engram_server::audit::open_ring(keys, None)?;
            if spec.remote_realm {
                let s = Arc::new(StandIn::new()?);
                ring.register(Arc::clone(&s) as Arc<dyn Custodian>);
                ring.bind_realm(TENANTS[1].1, Arc::clone(&s) as Arc<dyn Custodian>);
                stand_in = Some(s);
            }
            at_rest = Some(AtRest::new(ring, Arc::new(engram_server::unix_ms)));
        }
        let mut paged = None;
        let store = if spec.paged {
            let at = dir.p("paged");
            let (store, cache) = open_paged(&at, at_rest.clone())?;
            paged = Some((at, cache));
            store
        } else {
            match &at_rest {
                Some(ar) => Store::with_at_rest(Arc::clone(ar)),
                None => Store::new(),
            }
        };
        let mut cfg = ServerConfig {
            security: security.map(Arc::new),
            realm_worker_reserve: spec.worker_reserve,
            ..ServerConfig::default()
        };
        if let Some((at, cache)) = &paged {
            cfg.paged_dir = Some(at.clone());
            cfg.paged_spill_cache = Some(Arc::clone(cache));
        }
        let host = Host::start(move || (store, Realm(1), Namespace(1)), cfg, HostOptions::default())
            .map_err(|e| format!("the arm's server did not boot: {e}"))?;
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind: {e}"))?;
        let server = host.serve(listener).map_err(|e| format!("serve: {e}"))?;
        let pki = engram_test_tls::pki();
        let client = spec.client_certificates.then(|| pki.client_identity("engram bench floor client", None, 7));
        let tls = spec.tls.then(|| {
            let cfg = match &client {
                Some(id) => pki.client_config_as(id),
                None => pki.client_config(),
            };
            (cfg, "localhost".to_string())
        });
        let mut arm = Arm {
            spec,
            addr: server.local_addr(),
            tls,
            at_rest,
            stand_in,
            paged,
            client,
            server: Some(server),
            host,
            _dir: dir,
        };
        arm.seed(people)?;
        if let Some((at, cache)) = &arm.paged {
            spill(arm.host.store(), at, cache)?;
        }
        Ok(arm)
    }

    /// Where its clients connect: as both tenants in turn, or as the first
    /// alone; as scheme `none` on a server with no security.
    pub fn target(&self, tenants: Tenants) -> Target {
        let logins = if !self.spec.auth {
            Vec::new()
        } else {
            let n = match tenants {
                Tenants::Both => 2,
                Tenants::First => 1,
            };
            TENANTS[..n]
                .iter()
                .map(|(who, _)| Login::Basic {
                    principal: who.to_string(),
                    password: PASSWORD.to_string(),
                })
                .collect()
        };
        Target {
            addr: self.addr.to_string(),
            tls: self.tls.clone(),
            logins,
        }
    }

    /// A session of realm 1's administrator, in process: its statements are
    /// the program's, administering without TLS in every profile, so the
    /// arms keep the configuration they time.
    fn admin(&self) -> Result<Client, String> {
        let logon = Logon::Basic {
            principal: ADMIN,
            password: PASSWORD,
        };
        in_process(&self.host, logon, None)
    }

    /// Run `statements` as realm 1's administrator, in process, each
    /// refused by name if the server refuses it: what a measurement sets up
    /// on an arm beyond its spec (a column put under `AUDIT READS`, say),
    /// crossing none of the sockets a round times.
    pub fn administer(&self, statements: &[&str]) -> Result<(), String> {
        let mut tad = self.admin().map_err(|e| format!("the administrator: {e}"))?;
        for q in statements {
            tad.run(q).map_err(|e| format!("administering ({q}): {e}"))?;
        }
        Ok(())
    }

    /// Serve this arm's metrics on a loopback port of its own, as
    /// `metrics_addr` serves a deployment's, for a harness that reads the
    /// server's counters from outside (`boltfloor --audited-reads`). The
    /// counters are the process's, every arm's at once. The listener is the
    /// arm's control's, so the arm's shutdown ends it.
    pub fn serve_metrics(&self) -> Result<SocketAddr, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("the metrics listener's bind: {e}"))?;
        let addr = listener.local_addr().map_err(|e| format!("the metrics listener: {e}"))?;
        engram_server::metrics::spawn_metrics_listener_on(listener, self.host.store().clone(), self.host.control())
            .map_err(|e| format!("the metrics listener: {e}"))?;
        Ok(addr)
    }

    /// The store's sealing, on an arm with keys.
    pub fn at_rest(&self) -> Option<&Arc<AtRest>> {
        self.at_rest.as_ref()
    }

    /// The stand-in key manager, on an arm with a remote realm.
    pub fn stand_in(&self) -> Option<&Arc<StandIn>> {
        self.stand_in.as_ref()
    }

    /// The client certificate, and its key, that the arm's clients present,
    /// on an arm whose server asks for one: for a client this process did not
    /// build, given them in files (`boltfloor --tls-client-cert`).
    pub fn client_identity(&self) -> Option<&engram_test_tls::ClientIdentity> {
        self.client.as_ref()
    }

    fn seed(&mut self, people: u64) -> Result<(), String> {
        let tenants = if self.spec.auth { 2 } else { 1 };
        let auth = self.spec.auth;
        let name = move |cid: usize| if auth { TENANTS[cid].0 } else { "open" };
        let target = self.target(Tenants::Both);
        for cid in 0..tenants {
            // In process, as each tenant: seeding is none of what the arm
            // times, and crosses no socket.
            let login = target.login(cid);
            let mut c = in_process(&self.host, login.logon(), None).map_err(|e| format!("seeding: {e}"))?;
            let run = |c: &mut Client, q: &str| c.run(q).map(|_| ()).map_err(|e| format!("seeding ({q}): {e}"));
            run(&mut c, "CREATE INDEX person_id FOR (p:Person) ON (p.id)")?;
            let mut at = 0u64;
            while at < people {
                let to = (at + 5_000).min(people);
                run(
                    &mut c,
                    &format!(
                        "UNWIND range({at}, {}) AS i \
                         CREATE (:Person {{id: i, firstName: 'f' + toString(i), lastName: 'l' + toString(i)}})",
                        to - 1
                    ),
                )?;
                at = to;
            }
            let mut at = 0u64;
            while at < people {
                let to = (at + 2_000).min(people);
                run(
                    &mut c,
                    &format!(
                        "UNWIND range({at}, {}) AS i UNWIND range(1, 5) AS d \
                         MATCH (a:Person {{id: i}}), (b:Person {{id: (i + d) % {people}}}) \
                         CREATE (a)-[:KNOWS]->(b)",
                        to - 1
                    ),
                )?;
                at = to;
            }
            // Each tenant leaves its mark, and must find its own alone: its
            // sessions run in its own realm, as its principal.
            run(&mut c, &format!("CREATE (:FloorTenant {{name: '{}'}})", name(cid)))?;
        }
        // Found over the transport the arm is timed on, by the sessions a
        // round opens.
        for cid in 0..tenants {
            let mut c = target.connect(cid).map_err(|e| format!("checking the tenants: {e}"))?;
            let names = c
                .query("MATCH (t:FloorTenant) RETURN t.name")
                .map_err(|e| format!("checking the tenants: {e}"))?;
            let me = name(cid);
            if names != vec![engram_cypher::Value::List(vec![engram_cypher::Value::Str(me.to_string())].into())] {
                return Err(format!("{me}'s session found the tenants {names:?}: it is not in its own realm alone"));
            }
        }
        if self.spec.encrypt_first_name {
            let mut tad = self.admin().map_err(|e| format!("the administrator: {e}"))?;
            for q in [
                "CREATE COLUMN KEY floor_pii ON GRAPH 1/1",
                "ALTER PROPERTY firstName ON GRAPH 1/1 ENCRYPT WITH KEY floor_pii",
            ] {
                tad.run(q).map_err(|e| format!("encrypting the column ({q}): {e}"))?;
            }
        }
        Ok(())
    }
}

impl Drop for Arm {
    fn drop(&mut self) {
        drop(self.server.take());
        let _ = self.host.shutdown(Duration::from_secs(10));
    }
}

/// Which tenants a pair's clients log on as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tenants {
    /// Both, alternating by client.
    Both,
    /// Realm 1's alone.
    First,
}

/// A verifier file for the floor's password, at a test's cost (the PHC
/// carries its own parameters): LOGON is not what the floor times.
fn verifier(dir: &Scratch, who: &str) -> Result<String, String> {
    let phc = engram_authz::hash_password(PASSWORD, &SystemKeyRng::new(), (64, 1, 1))
        .map_err(|e| format!("a verifier: {e:?}"))?;
    let p = dir.p(&format!("secrets/{who}.phc"));
    std::fs::write(&p, format!("{phc}\n")).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(format!("'file:{}'", p.display()))
}

/// The arm's security configuration: two tenants and realm 1's
/// administrator; rate limits raised past anything a floor reaches, so they
/// are on and never bind; and what `spec` adds. An arm with authentication
/// off has `[auth] mode = "off"` and its `[tls]` alone: its sessions carry no
/// principal and hand out their bookmarks in the clear, as a server's with no
/// security configuration do.
fn security_text(dir: &Scratch, spec: &ArmSpec) -> Result<String, String> {
    // Under `[tls]`, the lines that ask every client for a certificate the
    // tests' authority issued, on an arm that asks for one.
    let client_lines = || {
        if spec.client_certificates {
            engram_test_tls::pki().client_auth_lines(engram_test_tls::ClientAuth::Required)
        } else {
            String::new()
        }
    };
    if !spec.auth {
        let mut t = String::from("[auth]\nmode = \"off\"\n\n");
        if spec.tls {
            t.push_str(&engram_test_tls::pki().tls_section());
            t.push_str(&client_lines());
        }
        return Ok(t);
    }
    let mut t = String::from("[auth]\nadmin_step_up = false\n\n");
    for (i, (who, realm)) in TENANTS.iter().enumerate() {
        t.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = [{}]\nroles = [\"tenant{}\"]\n\n",
            verifier(dir, who)?,
            realm.0,
            i + 1
        ));
    }
    t.push_str(&format!(
        "[[auth.local]]\nsubject = \"{ADMIN}\"\nverifier = {}\nrealms = [1]\nroles = [\"tenant_admin:1\"]\n\n",
        verifier(dir, ADMIN)?
    ));
    for (i, (_, realm)) in TENANTS.iter().enumerate() {
        let role = format!("tenant{}", i + 1);
        t.push_str(&format!("[[auth.role]]\nname = \"{role}\"\n\n"));
        for action in ["read", "write", "schema_write"] {
            t.push_str(&format!(
                "[[auth.grant]]\nrole = \"{role}\"\naction = \"{action}\"\nresource = \"realm:{}\"\n\n",
                realm.0
            ));
        }
        // TRACE, for the probe's one marked statement; DECRYPT of the column
        // the encrypted arm encrypts. Both arms carry both, so their policies
        // are the same size.
        t.push_str(&format!("[[auth.grant]]\nrole = \"{role}\"\naction = \"trace\"\nresource = \"server\"\n\n"));
        t.push_str(&format!(
            "[[auth.grant]]\nrole = \"{role}\"\naction = \"decrypt\"\nresource = \"property:{}/1/firstName\"\n\n",
            realm.0
        ));
    }
    t.push_str("[[namespace]]\nrealm = 2\nnamespace = 1\n\n");
    let big = 1_000_000_000_000u64;
    t.push_str(&format!(
        "[limits]\nstatements_per_second = {big}\nstatement_burst = {big}\nrealm_statements_per_second = {big}\n\
         realm_statement_burst = {big}\nrows_per_second = {big}\nrows_burst = {big}\nrealm_rows_per_second = {big}\n\
         realm_rows_burst = {big}\n"
    ));
    if let Some(mb) = spec.unpulled_results_mb {
        t.push_str(&format!("unpulled_results_mb = {mb}\n"));
    }
    t.push('\n');
    if spec.keys {
        t.push_str(&format!(
            "[keys]\nkeystore = {}\nunlock_file = {}\n\n",
            lit(&dir.p("keys/keystore")),
            lit(&dir.p("keys/unlock")),
        ));
    }
    if spec.audit {
        t.push_str(&format!(
            "[audit]\ndir = {}\nbeacons = {}\n",
            lit(&dir.p("audit")),
            lit(&dir.p("beacons/beacons")),
        ));
        if let Some(n) = spec.audit_beacon_every {
            t.push_str(&format!("beacon_every = {n}\n"));
        }
        if let Some(secs) = spec.audit_beacon_interval_secs {
            t.push_str(&format!("beacon_interval_secs = {secs}\n"));
        }
        t.push('\n');
    }
    if spec.tls {
        t.push_str(&engram_test_tls::pki().tls_section());
        t.push_str(&client_lines());
        t.push('\n');
    }
    Ok(t)
}

// ─── Probes: what no round can see ──────────────────────────────────────────

/// The two counters of a statement start that resolves its keys (remediation
/// plan M26), for a statement of `realm` starting on `arm`: read under a
/// trace of the store's own resolve, the call every statement's start makes.
/// `(statements resolved, keys resolved)`.
pub fn key_start_probe(arm: &Arm, realm: Realm) -> Result<(u64, u64), String> {
    let at_rest = arm.at_rest().ok_or("the arm seals nothing at rest")?;
    let view = engram_store::KeyView::statement((realm, Namespace(1)), &[]);
    let (resolved, trace) = engram_observe::with_trace(|| at_rest.resolve(&view));
    resolved.map_err(|e| format!("realm {}'s statement start: {e}", realm.0))?;
    let c = trace.counters();
    let get = |k: &str| c.get(k).copied().unwrap_or(0);
    Ok((
        get("store.statements whose keys were resolved at their start"),
        get("keyring.keys resolved at a statement's start"),
    ))
}

/// Where the server's trace lines go while a probe reads them.
struct Capture(Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Capture {
    fn log(&self, _level: engram_observe::log::Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// Run `query` once as client 0 of `target`, marked for the server to trace,
/// and return the counters its trace recorded, with its first column's
/// values. The marker is honoured for a principal holding TRACE, which the
/// floor's tenants do.
pub fn traced(target: &Target, query: &str) -> Result<(std::collections::BTreeMap<String, u64>, Vec<engram_cypher::Value>), String> {
    let mut c = target.connect(0).map_err(|e| format!("the probe: {e}"))?;
    let capture = Arc::new(Capture(Mutex::new(Vec::new())));
    let before = engram_observe::log::set_sink(Some(Arc::clone(&capture) as Arc<dyn engram_observe::log::LogSink>));
    let rows = c.query(&format!("{} {query}", engram_bolt::TRACE_MARKER));
    engram_observe::log::set_sink(before);
    let rows = rows.map_err(|e| format!("the probe ({query}): {e}"))?;
    let mut counters = std::collections::BTreeMap::new();
    for line in capture.0.lock().unwrap_or_else(|e| e.into_inner()).iter() {
        let Some(rest) = line.strip_prefix("[trace-counters]") else { continue };
        let rest = rest.trim_start();
        let Some((n, name)) = rest.split_once(char::is_whitespace) else { continue };
        if let Ok(n) = n.parse::<u64>() {
            counters.insert(name.trim().to_string(), n);
        }
    }
    Ok((counters, rows))
}

// ─── The pairs ──────────────────────────────────────────────────────────────

/// What a pair proves before it times anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// Nothing beyond each round's own checks.
    None,
    /// Realm 2's statement start resolves keys on arm B and not on arm A,
    /// and realm 1's — the one timed — resolves none on either.
    RemoteRealm,
    /// A read of `firstName` decrypts values on arm B and none on arm A, and
    /// answers the same on both.
    EncryptedColumn,
    /// A result past arm A's allowance is refused there and answered on B.
    Allowance,
    /// A write seals its values at rest on arm B and none on arm A, and a
    /// read of what was seeded opens values at rest on B and none on A,
    /// answering the same on both.
    Sealed,
    /// One client's statements are handed past the dispatch's queue on arm
    /// A, the uniform share, and none on arm B, the reserve-based share,
    /// under which every turn is admitted by the queue (ledger L-1367).
    Reserve,
}

/// One A/B: two arms that differ in one mechanism, the shapes it is timed
/// on, and how its arms are told apart.
#[derive(Debug, Clone, Copy)]
pub struct Pair {
    /// What `--ab` calls it.
    pub name: &'static str,
    /// The question it answers.
    pub question: &'static str,
    /// Arm A: its label and its server.
    pub a: (&'static str, ArmSpec),
    /// Arm B.
    pub b: (&'static str, ArmSpec),
    /// The shapes timed, by name.
    pub shapes: &'static [&'static str],
    /// Who the clients log on as.
    pub tenants: Tenants,
    /// What is proved before timing.
    pub probe: Probe,
}

/// The arm with keys sealed at rest, and its audit trail, that the key and
/// column pairs share.
const KEYED: ArmSpec = ArmSpec {
    keys: true,
    audit: true,
    ..ArmSpec::SECURED
};

/// Every pair `boltfloor --ab` runs.
pub const PAIRS: &[Pair] = &[
    Pair {
        name: "auth",
        question: "what an authenticated session adds to a statement (policy, the registry's standing, the result \
                   ledger and its hold until written, the sealed bookmark): scheme none against two tenants logging \
                   on with passwords, both over TLS",
        a: ("scheme none", ArmSpec::OPEN),
        b: ("two tenants, passwords", ArmSpec::SECURED),
        shapes: &["return-1", "stream-under-64k", "stream-over-64k"],
        tenants: Tenants::Both,
        probe: Probe::None,
    },
    Pair {
        name: "bookmarks",
        question: "what sealing a bookmark costs a reply (P12, <= 1% on the short-query floor): sealed against \
                   withheld, on one secured server",
        a: ("sealed", ArmSpec::SECURED),
        b: (
            "withheld",
            ArmSpec {
                withhold_bookmarks: true,
                ..ArmSpec::SECURED
            },
        ),
        shapes: &["return-1", "node-create"],
        tenants: Tenants::Both,
        probe: Probe::None,
    },
    Pair {
        name: "tls",
        question: "what TLS costs a secured server's replies (P7, <= 5% on a streaming read): plaintext against TLS",
        a: ("plaintext", ArmSpec::PLAINTEXT),
        b: ("TLS", ArmSpec::SECURED),
        shapes: &["return-1", "stream-under-64k", "stream-over-64k"],
        tenants: Tenants::Both,
        probe: Probe::None,
    },
    Pair {
        name: "remote",
        question: "what a realm bound to a remote key manager costs every other realm's statements and commits \
                   (M26): no realm remote against realm 2 remote, timed in realm 1",
        a: ("no realm remote", KEYED),
        b: (
            "realm 2 remote",
            ArmSpec {
                remote_realm: true,
                ..KEYED
            },
        ),
        shapes: &["return-1", "node-create"],
        tenants: Tenants::First,
        probe: Probe::RemoteRealm,
    },
    Pair {
        name: "columns",
        question: "what an encrypted column costs a statement (RP11: plan time only, none per row): firstName plain \
                   against encrypted, read by a tenant that may decrypt it",
        a: ("plain", KEYED),
        b: (
            "firstName encrypted",
            ArmSpec {
                encrypt_first_name: true,
                ..KEYED
            },
        ),
        shapes: &["return-1", "point-read"],
        tenants: Tenants::First,
        probe: Probe::EncryptedColumn,
    },
    Pair {
        name: "results",
        question: "what the result allowance costs (M40, the bisect lever): unpulled_results_mb 16 against 0",
        a: (
            "16 MiB allowance",
            ArmSpec {
                unpulled_results_mb: Some(16),
                ..ArmSpec::SECURED
            },
        ),
        b: (
            "no allowance (0)",
            ArmSpec {
                unpulled_results_mb: Some(0),
                ..ArmSpec::SECURED
            },
        ),
        shapes: &["return-1", "stream-under-64k", "stream-over-64k"],
        tenants: Tenants::Both,
        probe: Probe::Allowance,
    },
    Pair {
        name: "sealed",
        question: "what sealing values at rest under their namespace's key costs a statement — the seal on a commit, \
                   and the open on a read of a node's record from disk (remediation plan NEW-3, V12): no keystore \
                   against a keystore every value is sealed under, both stores paged and their graphs read from \
                   segment files, with no audit trail on either",
        a: (
            "not sealed",
            ArmSpec {
                paged: true,
                ..ArmSpec::SECURED
            },
        ),
        b: (
            "sealed at rest",
            ArmSpec {
                keys: true,
                paged: true,
                ..ArmSpec::SECURED
            },
        ),
        // `node-read`, not `point-read`: a read of a label's properties is
        // answered from its columns in memory once one read has built them,
        // and opens nothing; a whole node is gathered from its record, and
        // opens it, on every statement.
        shapes: &["return-1", "node-read", "node-create"],
        tenants: Tenants::Both,
        probe: Probe::Sealed,
    },
    Pair {
        name: "reserve",
        question: "what the reserve-based share of the engine workers costs a statement's admission (ledger L-1367, \
                   RP9 and RP10): the uniform share against realm_worker_reserve = 8, two tenants on each arm. With \
                   two tenants both shares give a realm every worker but one; what differs is the admission, every \
                   turn by the dispatch's queue under its lock on B, where A hands a session's turn to the worker \
                   that served it last",
        a: ("uniform share", ArmSpec::SECURED),
        b: (
            "reserve, bound 8",
            ArmSpec {
                worker_reserve: Some(8),
                ..ArmSpec::SECURED
            },
        ),
        shapes: &["return-1", "point-read", "node-create"],
        tenants: Tenants::Both,
        probe: Probe::Reserve,
    },
];

/// The pair named `name`.
pub fn pair(name: &str) -> Option<&'static Pair> {
    PAIRS.iter().find(|p| p.name == name)
}

/// What one round must show for `spec`'s arm to be the arm it is quoted for.
/// `None` — it is; otherwise why not.
pub fn refuted(spec: &ArmSpec, r: &Round, clients: usize) -> Option<String> {
    if r.errors > 0 {
        return Some(format!("{} statement(s) failed: {}", r.errors, r.first_error.as_deref().unwrap_or("")));
    }
    if r.ops == 0 {
        return Some("no statement completed".into());
    }
    let begun = if spec.auth { r.ops } else { 0 };
    if r.begun_as_principal != begun {
        return Some(format!(
            "{} statement(s) began under a principal for {} run: an arm {} authentication begins {begun}",
            r.begun_as_principal,
            r.ops,
            if spec.auth { "with" } else { "without" },
        ));
    }
    let handshakes = if spec.tls { clients as u64 } else { 0 };
    if r.tls_handshakes != handshakes {
        return Some(format!(
            "{} TLS handshake(s) for {clients} client(s): a {} arm makes {handshakes}",
            r.tls_handshakes,
            if spec.tls { "TLS" } else { "plaintext" },
        ));
    }
    let sealed = if spec.auth && !spec.withhold_bookmarks { r.ops } else { 0 };
    if r.sealed_bookmarks != sealed {
        return Some(format!(
            "{} of {} statement(s) were handed a sealed bookmark: this arm hands out {sealed}",
            r.sealed_bookmarks, r.ops
        ));
    }
    if spec.withhold_bookmarks && r.no_bookmark != r.ops {
        return Some(format!("{} of {} statement(s) were handed no bookmark, where all must be", r.no_bookmark, r.ops));
    }
    if spec.worker_reserve.is_some() && r.handed_past_the_queue > 0 {
        return Some(format!(
            "{} turn(s) were handed past the dispatch's queue: under the reserve every turn goes by the queue",
            r.handed_past_the_queue
        ));
    }
    None
}

/// How `run_ab` runs a pair.
#[derive(Debug, Clone)]
pub struct AbOptions {
    /// The client counts, each timed in turn.
    pub clients: Vec<usize>,
    /// Each round's timed window, in seconds.
    pub secs: f64,
    /// Rounds per shape and client count, the arms interleaved in each.
    pub rounds: usize,
    /// Persons seeded in each tenant's graph.
    pub people: u64,
    /// The shapes, when not the pair's own.
    pub shapes: Option<Vec<String>>,
    /// Who the clients log on as, when not as the pair says: `First` puts
    /// every client of an authenticated arm in realm 1, on the one graph an
    /// open arm's clients share. A pair whose probe proves the first
    /// tenant's realm alone (`remote`, `columns`) refuses any other.
    pub tenants: Option<Tenants>,
}

/// The median of `v`, and its range.
pub fn median_range(v: &[f64]) -> (f64, f64, f64) {
    if v.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let m = s.len() / 2;
    let med = if s.len() % 2 == 1 { s[m] } else { (s[m - 1] + s[m]) / 2.0 };
    (med, s[0], s[s.len() - 1])
}

/// Run `pair` and print its report in the measurements ledger's form: per
/// shape and client count, each arm's median statements a second with its
/// range, the time a statement takes, and whether the ranges are apart.
/// Returns how many rounds were not quoted.
pub fn run_ab(pair: &Pair, opts: &AbOptions) -> Result<usize, String> {
    let tenants = opts.tenants.unwrap_or(pair.tenants);
    // The remote and columns probes prove their mechanism in the realm the
    // pair times, the first tenant's. Timing another tenant's clients beside
    // it would quote figures no probe describes, under the pair's question.
    let other_realm = match pair.probe {
        Probe::RemoteRealm => Some("is the one bound to the stand-in key manager, which resolves its own keys"),
        Probe::EncryptedColumn => Some("holds firstName plain, so its reads decrypt nothing"),
        Probe::None | Probe::Allowance | Probe::Sealed | Probe::Reserve => None,
    };
    if let (Some(why), true) = (other_realm, tenants != pair.tenants) {
        return Err(format!(
            "--ab {} times its first tenant's realm alone, the realm its probe proves: --tenants {} would time \
             realm 2 as well, which {why}; nothing was timed",
            pair.name,
            match tenants {
                Tenants::Both => "both",
                Tenants::First => "one",
            },
        ));
    }
    let shapes: Vec<&'static Shape> = match &opts.shapes {
        Some(names) => names
            .iter()
            .map(|n| shape(n).ok_or_else(|| format!("no shape `{n}`")))
            .collect::<Result<_, _>>()?,
        None => pair.shapes.iter().map(|n| shape(n).expect("a pair names its shapes")).collect(),
    };
    let a = Arm::boot(pair.a.1, opts.people)?;
    // Two arms that differ only in the process's switch are one server.
    let b_own = if pair.b.1.server() == pair.a.1.server() {
        None
    } else {
        Some(Arm::boot(pair.b.1, opts.people)?)
    };
    let b = b_own.as_ref().unwrap_or(&a);
    println!("# boltfloor --ab {}: {}", pair.name, pair.question);
    println!(
        "# A = {}, B = {}; {} rounds of {} s per shape and client count, arms interleaved; {} persons a tenant; \
         clients log on as {}; build={} engram={}",
        pair.a.0,
        pair.b.0,
        opts.rounds,
        opts.secs,
        opts.people,
        match tenants {
            Tenants::Both => "both tenants in turn",
            Tenants::First => "realm 1's tenant",
        },
        if cfg!(debug_assertions) { "debug" } else { "release" },
        engram::VERSION,
    );
    prove(pair, &a, b)?;
    let (ta, tb) = (a.target(tenants), b.target(tenants));
    let mut refused = 0usize;
    println!("| shape | clients | A ops/s | B ops/s | A µs/statement | B µs/statement | B against A | ranges |");
    println!("|---|---:|---|---|---:|---:|---:|---|");
    for &clients in &opts.clients {
        for shape in &shapes {
            let mut got: [Vec<f64>; 2] = [Vec::new(), Vec::new()];
            let mut seen = [Round::default(), Round::default()];
            for r in 0..opts.rounds {
                // The arm that goes first alternates round by round.
                let order = if r % 2 == 0 { [0usize, 1] } else { [1, 0] };
                for i in order {
                    let (spec, target) = if i == 0 { (&pair.a.1, &ta) } else { (&pair.b.1, &tb) };
                    engram_bolt::server::withhold_bookmarks_for_measurement(spec.withhold_bookmarks);
                    let res = round(target, shape, clients, opts.secs, r * 2 + i, opts.people);
                    engram_bolt::server::withhold_bookmarks_for_measurement(false);
                    let res = res?;
                    if let Some(why) = refuted(spec, &res, clients) {
                        refused += 1;
                        eprintln!(
                            "[boltfloor] NOT QUOTED: {} {} clients={clients} round {r} arm {}: {why}",
                            pair.name,
                            shape.name,
                            if i == 0 { "A" } else { "B" }
                        );
                        continue;
                    }
                    let s = &mut seen[i];
                    s.ops += res.ops;
                    s.begun_as_principal += res.begun_as_principal;
                    s.tls_handshakes += res.tls_handshakes;
                    s.sealed_bookmarks += res.sealed_bookmarks;
                    s.no_bookmark += res.no_bookmark;
                    s.handed_past_the_queue += res.handed_past_the_queue;
                    got[i].push(res.ops_per_s());
                }
            }
            let (ma, la, ha) = median_range(&got[0]);
            let (mb, lb, hb) = median_range(&got[1]);
            let us = |ops: f64| if ops > 0.0 { 1e6 * clients as f64 / ops } else { 0.0 };
            let name = format!("{}{}", shape.name, if shape.writes { " (write)" } else { "" });
            if got[0].is_empty() || got[1].is_empty() {
                // An arm with no round quoted has no figure to compare.
                println!("| {name} | {clients} | not quoted | not quoted | | | | |");
            } else {
                let delta = 100.0 * (us(mb) - us(ma)) / us(ma);
                let apart = if lb > ha || hb < la { "apart" } else { "overlap" };
                println!(
                    "| {name} | {clients} | {ma:.0} ({la:.0}–{ha:.0}) | {mb:.0} ({lb:.0}–{hb:.0}) | {:.1} | {:.1} | {delta:+.1}% | {apart} |",
                    us(ma),
                    us(mb),
                );
            }
            for (i, s) in seen.iter().enumerate() {
                println!(
                    "#   arm {} {} clients={clients}: {} statement(s) in {} quoted round(s); begun as a principal {}, \
                     TLS handshakes {}, sealed bookmarks {}, no bookmark {}, turns handed past the queue {}",
                    if i == 0 { "A" } else { "B" },
                    shape.name,
                    s.ops,
                    got[i].len(),
                    s.begun_as_principal,
                    s.tls_handshakes,
                    s.sealed_bookmarks,
                    s.no_bookmark,
                    s.handed_past_the_queue
                );
            }
        }
    }
    if let Some(s) = b.stand_in() {
        println!("# the stand-in key manager unwrapped {} key(s) over the run", s.unwraps());
    }
    let _ = io::stdout().flush();
    Ok(refused)
}

/// What `pair` proves before anything is timed; an `Err` refuses it.
fn prove(pair: &Pair, a: &Arm, b: &Arm) -> Result<(), String> {
    match pair.probe {
        Probe::None => Ok(()),
        Probe::RemoteRealm => {
            let (remote, timed) = (TENANTS[1].1, TENANTS[0].1);
            let a2 = key_start_probe(a, remote)?;
            let b2 = key_start_probe(b, remote)?;
            let a1 = key_start_probe(a, timed)?;
            let b1 = key_start_probe(b, timed)?;
            println!(
                "# probe: realm 2's statement start resolved (statements, keys) {a2:?} on A and {b2:?} on B; realm 1's \
                 {a1:?} on A and {b1:?} on B; any realm remote: A {}, B {}",
                a.at_rest().is_some_and(|r| r.ring().any_remote()),
                b.at_rest().is_some_and(|r| r.ring().any_remote()),
            );
            if a2 != (0, 0) || b2.0 == 0 || b2.1 == 0 || a1 != (0, 0) || b1 != (0, 0) {
                return Err("the remote realm's probe did not come out as its arms say: the run is refused".into());
            }
            Ok(())
        }
        Probe::EncryptedColumn => {
            let q = "MATCH (p:Person {id: 1}) RETURN p.firstName";
            let (ca, va) = traced(&a.target(Tenants::First), q)?;
            let (cb, vb) = traced(&b.target(Tenants::First), q)?;
            let dec = |c: &std::collections::BTreeMap<String, u64>| c.get("columns.values decrypted").copied().unwrap_or(0);
            println!(
                "# probe: `{q}` decrypted {} value(s) on A and {} on B, and answered {va:?} and {vb:?}; traced counters \
                 {} on A and {} on B",
                dec(&ca),
                dec(&cb),
                ca.len(),
                cb.len()
            );
            if ca.is_empty() || cb.is_empty() || dec(&ca) != 0 || dec(&cb) == 0 || va != vb {
                return Err("the encrypted column's probe did not come out as its arms say: the run is refused".into());
            }
            Ok(())
        }
        Probe::Allowance => {
            let q = "UNWIND range(1, 300000) AS i RETURN i, 'floor-allowance' AS s";
            let mut ca = a.target(Tenants::First).connect(0).map_err(|e| format!("the probe: {e}"))?;
            let mut cb = b.target(Tenants::First).connect(0).map_err(|e| format!("the probe: {e}"))?;
            let ra = ca.run(q);
            let rb = cb.run(q);
            println!("# probe: a result of about 33 MB was {ra:?} on A and {rb:?} on B (Ok = its rows, answered)");
            if !allowance_held(&ra, &rb, 300_000, a.spec.unpulled_results_mb) {
                return Err("the allowance's probe did not come out as its arms say: the run is refused".into());
            }
            Ok(())
        }
        Probe::Reserve => {
            // One client, one statement at a time: on the uniform share each
            // turn after the first goes back to the worker that served it.
            let handed = |arm: &Arm| -> Result<u64, String> {
                let mut c = arm.target(Tenants::First).connect(0).map_err(|e| format!("the probe: {e}"))?;
                let before = handed_past_the_queue();
                for _ in 0..200 {
                    c.run("RETURN 1").map_err(|e| format!("the probe: {e}"))?;
                }
                Ok(handed_past_the_queue() - before)
            };
            let (ha, hb) = (handed(a)?, handed(b)?);
            println!(
                "# probe: of 200 statements on one connection, {ha} turn(s) were handed past the queue on A and {hb} on B"
            );
            if ha == 0 || hb != 0 {
                return Err("the reserve's probe did not come out as its arms say: the run is refused".into());
            }
            Ok(())
        }
        Probe::Sealed => {
            // Each tenant's read and write, so both realms are proved: the
            // timed clients log on as either.
            let read = "MATCH (p:Person {id: 1}) RETURN p";
            let q = "CREATE (:FloorSealProbe {n: 1})";
            let count = |c: &std::collections::BTreeMap<String, u64>, k: &str| c.get(k).copied().unwrap_or(0);
            let sealed = |c: &std::collections::BTreeMap<String, u64>| count(c, "store.values sealed at rest");
            let opened = |c: &std::collections::BTreeMap<String, u64>| count(c, "store.values opened at rest");
            for (cid, (who, _)) in TENANTS.iter().enumerate() {
                let one = |arm: &Arm| -> Target {
                    let target = arm.target(Tenants::Both);
                    Target {
                        logins: vec![target.logins[cid].clone()],
                        ..target
                    }
                };
                // The read first, of a person the seed wrote and the boot
                // spilled: it is read from a segment file, where arm B holds
                // it sealed and a read must open it. Read twice, and the
                // second traced: what a read opens once nothing it reads is
                // new to the graph, as in a timed round.
                for arm in [a, b] {
                    traced(&one(arm), read)?;
                }
                let (ra, va) = traced(&one(a), read)?;
                let (rb, vb) = traced(&one(b), read)?;
                println!(
                    "# probe: `{read}` by {who} opened {} value(s) at rest on A and {} on B, and answered {va:?} and \
                     {vb:?}; traced counters {} on A and {} on B",
                    opened(&ra),
                    opened(&rb),
                    ra.len(),
                    rb.len()
                );
                if ra.is_empty() || rb.is_empty() || opened(&ra) != 0 || opened(&rb) == 0 || va != vb || va.is_empty() {
                    return Err("the sealed probe did not come out as its arms say: the run is refused".into());
                }
                let probe = |arm: &Arm| traced(&one(arm), q).map(|(c, _)| c);
                let (ca, cb) = (probe(a)?, probe(b)?);
                println!(
                    "# probe: `{q}` by {who} sealed {} value(s) at rest on A and {} on B; traced counters {} on A and {} on B",
                    sealed(&ca),
                    sealed(&cb),
                    ca.len(),
                    cb.len()
                );
                if ca.is_empty() || cb.is_empty() || sealed(&ca) != 0 || sealed(&cb) == 0 {
                    return Err("the sealed probe did not come out as its arms say: the run is refused".into());
                }
            }
            Ok(())
        }
    }
}

/// Whether the allowance's probe came out as its arms say: arm A, whose
/// allowance is `cap_mb`, refused the result by name — the allowance's own
/// refusal, naming that allowance in bytes — and arm B answered its `rows`.
/// Any other failure on A — a dropped connection, a timeout, a principal
/// whose other results fill the allowance — is not the allowance, and proves
/// nothing about it.
fn allowance_held(ra: &io::Result<u64>, rb: &io::Result<u64>, rows: u64, cap_mb: Option<u64>) -> bool {
    let Some(mb) = cap_mb else { return false };
    let named = format!("larger than the {} bytes of unpulled results one principal may hold", mb << 20);
    matches!(ra, Err(e) if e.to_string().contains(&named)) && matches!(rb, Ok(n) if *n == rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the server says when a result passes a 16 MiB allowance, as the
    /// client hands it on.
    const REFUSED_BY_NAME: &str = "query failed: Map({\"message\": Str(\"the statement's result is larger than the \
                                   16777216 bytes of unpulled results one principal may hold, and was not kept; \
                                   return less, or page through it\")})";

    /// A probe proves the allowance only if arm A's refusal is the
    /// allowance's own, for arm A's allowance: any other failure there — a
    /// dropped connection, a timeout, a principal whose other results fill
    /// it, another allowance — says nothing about it.
    #[test]
    fn the_allowance_probe_takes_only_the_allowances_own_refusal() {
        let refused = |why: &str| -> io::Result<u64> { Err(io::Error::other(why.to_string())) };
        assert!(allowance_held(&refused(REFUSED_BY_NAME), &Ok(300_000), 300_000, Some(16)));
        for other in [
            "connection reset by peer",
            "the statement ran past its timeout",
            "query failed: this principal's results awaiting PULL, or pulled and not yet read from their \
             connections, would pass the 16777216 bytes it may hold",
            &REFUSED_BY_NAME.replace("16777216", "1073741824"),
        ] {
            assert!(!allowance_held(&refused(other), &Ok(300_000), 300_000, Some(16)), "taken for the allowance: {other}");
        }
        assert!(!allowance_held(&refused(REFUSED_BY_NAME), &Ok(300_000), 300_000, None), "arm A has no allowance set");
        assert!(!allowance_held(&Ok(300_000), &Ok(300_000), 300_000, Some(16)), "A answered");
        assert!(!allowance_held(&refused(REFUSED_BY_NAME), &Ok(299_999), 300_000, Some(16)), "B answered short");
        assert!(!allowance_held(&refused(REFUSED_BY_NAME), &refused(REFUSED_BY_NAME), 300_000, Some(16)), "B refused");
    }

    /// A flag of [`TARGET_FLAGS`] given as the last argument, with no value
    /// after it, is refused by name, in every harness that reads them: read
    /// as not given, `--tls` given last reached the server in plaintext, and
    /// `--tls-name` given last checked the name `localhost`, each without a
    /// word (ledger L-1848); the others were refused, but as a flag missing
    /// its partner.
    #[test]
    fn a_reach_flag_given_last_with_no_value_is_refused_by_name() {
        let dir = std::env::temp_dir().join(format!("engram-floor-reach-flags-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, engram_test_tls::pki().ca_pem()).expect("the authority");
        let secret = dir.join("password");
        std::fs::write(&secret, "a password\n").expect("a password file");
        let (ca, secret) = (ca.display().to_string(), secret.display().to_string());
        let given = |a: &[&str]| a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert!(target_from_args("127.0.0.1:7687", &given(&["--tls", &ca, "--tls-name", "localhost"])).is_ok());
        for (before, last) in [
            (given(&[]), "--tls"),
            (given(&["--tls", &ca]), "--tls-name"),
            (given(&["--password-file", &secret]), "--user"),
            (given(&["--user", "alice"]), "--password-file"),
            (given(&["--tls", &ca, "--tls-client-key", &secret]), "--tls-client-cert"),
            (given(&["--tls", &ca, "--tls-client-cert", &secret]), "--tls-client-key"),
            (given(&["--tls", &ca]), "--auth"),
        ] {
            let mut argv = before;
            argv.push(last.to_string());
            match target_from_args("127.0.0.1:7687", &argv) {
                Ok(t) => panic!(
                    "{last} given last, with no value, was read as not given: {argv:?} reaches {} with TLS {}",
                    t.addr,
                    if t.tls.is_some() { "on" } else { "off" }
                ),
                Err(e) => assert!(e.contains(last) && e.contains("given none"), "{argv:?}: not refused by name: {e}"),
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A socket handed to [`Target::connect_over`] is checked against where
    /// the target says its server is, not against where the socket happens
    /// to be connected: one open to another server, whose certificate the
    /// same authority issued, so that a handshake there would complete, is
    /// refused by name before its handshake is begun.
    #[test]
    fn a_socket_open_to_a_server_other_than_the_targets_is_refused_by_name() {
        // The other server: it completes a handshake, then reads until its
        // client goes.
        let other = TcpListener::bind("127.0.0.1:0").expect("bind");
        let elsewhere = other.local_addr().expect("its address");
        let server = std::thread::spawn(move || {
            let (sock, _) = other.accept().expect("accept");
            if let Ok(mut s) = engram_test_tls::pki().accept(sock) {
                let mut buf = [0u8; 1024];
                while matches!(s.read(&mut buf), Ok(n) if n > 0) {}
            }
        });
        // The target's own server, which the socket is not connected to.
        let own = TcpListener::bind("127.0.0.1:0").expect("bind");
        let target = Target {
            addr: own.local_addr().expect("its address").to_string(),
            tls: Some((engram_test_tls::pki().client_config(), "localhost".to_string())),
            logins: Vec::new(),
        };
        // A socket open to the other server: the harness's own, from a
        // session whose handshake is done, so nothing in the clear is said
        // on it.
        let session = engram_test_tls::stream(elsewhere).expect("a session with the other server");
        let sock = session.get_ref().try_clone().expect("its socket");
        let refused = match target.connect_over(sock, 0) {
            Ok(_) => panic!("a socket open to {elsewhere} was taken for the target's server at {}", target.addr),
            Err(e) => e.to_string(),
        };
        assert!(
            refused.contains(&elsewhere.to_string()) && refused.contains(&target.addr),
            "the refusal names neither where the socket is connected nor where the target's server is: {refused}"
        );
        drop(session);
        server.join().expect("the other server");
    }
}
