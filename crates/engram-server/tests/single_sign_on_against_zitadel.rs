#![allow(clippy::disallowed_methods)]
//! Single sign-on against a real Zitadel (security milestone §4.3), through the
//! shipped binary: tokens Zitadel mints, verified against the keys Zitadel
//! publishes, over a real socket, into a data directory encrypted at rest by
//! default. The mock-issuer suite (`single_sign_on.rs`) proves the mapping
//! against the claims we believe Zitadel sends; this one proves it against the
//! claims Zitadel actually sends, and pins what a real login reports — its
//! lifetime, its `amr` — rather than what a document says it reports.
//!
//! What it holds the server to, with identities on both sides of a tenant
//! boundary:
//!
//! - **authentication** — a machine user's jwt-bearer token logs on; one minted
//!   for another audience, or with its signature altered, does not; a token
//!   outliving the configured maximum is refused;
//! - **authorization** — each organisation's realm is the server's `BIND ORG`,
//!   roles are the realm's own, a tenant administrator grants nothing outside
//!   its realm and reads nothing inside it, a reader cannot write, a person
//!   with no grant reads nothing;
//! - **step-up** — a token with no strong `amr` never reaches an
//!   administrative statement while step-up is on;
//! - **isolation** — one organisation's token opens no other's graph, and each
//!   tenant reads only what it wrote;
//! - **revocation** — `REVOKE SESSIONS` refuses the open session and every
//!   token issued before it, and not one issued after;
//! - **unbinding** — `UNBIND ORG` ends its members' open sessions at their
//!   next statement, a transaction's `COMMIT` included, and publishes
//!   nothing of the refused transaction (remediation plan M5);
//! - **the access review** — `SHOW PRIVILEGES` names each role a member's
//!   token confers, by the organisation and the role key it comes from
//!   (remediation plan M14);
//! - **the bootstrap token** — a server whose security administrators come
//!   from `admin_orgs` mints none, against a control with no administrator
//!   that must (remediation plan L3);
//! - **dual control** — on, as it ships: each `BIND ORG` and the shred wait
//!   for a second operator's approval, and neither requester can approve its
//!   own;
//! - **encryption at rest** — nothing either tenant wrote appears in any file
//!   of the data directory or the keystore, against a plaintext control that
//!   must be found; the catalogue survives a restart; a shred takes one
//!   tenant's realm and leaves the other's.
//!
//! Against the real Zitadel when `ENGRAM_TEST_ZITADEL_ISSUER` names the
//! issuer, and the identities are the `engram-e2e-identities` Secret's keys
//! exported under their own names: `ENGRAM_E2E_PROJECT_ID`,
//! `ENGRAM_E2E_ORG_ID`, `ENGRAM_E2E_OUTSIDER_ORG_ID`,
//! `ENGRAM_E2E_OPERATOR_ORG_ID`, and
//! `ENGRAM_E2E_{ADMIN,MEMBER,OUTSIDER,OPERATOR}_KEY` (Zitadel's JSON machine
//! keys, raw or base64). `ENGRAM_E2E_HUMAN_TOKENS`, optional, holds the access
//! tokens of real password logins as JSON — `{"e2e", "peer", "collab",
//! "tenant"}` — which `tests/live/zitadel-login.mjs` prints:
//! `ENGRAM_E2E_HUMAN_TOKENS="$(node tests/live/zitadel-login.mjs)"`. Every
//! credential is in the process environment, and none in a file. The server
//! trusts the platform's roots for it (`system_roots = true`).
//!
//! With no issuer named, against a stand-in in this process
//! (`engram-oidc/tests/support/zitadel.rs`): the same identities, keys made
//! for the run, its endpoints over https under an authority of its own that
//! the server is told to trust (`ca`) in place of the platform's roots, and
//! tokens shaped as the real one's — the people's included. So every run of
//! the server's suite holds the server to these assertions, which went stale
//! twice while only the owner's live runs reached them (ledger L-1175). The
//! live run is still what shows Zitadel sends that shape.
//!
//! The Secret holds one operator identity, so the second operator — the
//! principal each dual-controlled request waits for — is a local security and
//! key administrator the test configures beside the issuer. Dual control is
//! never turned off.
//!
//! Zitadel puts a token's roles under the project's own claim,
//! `urn:zitadel:iam:org:project:<project id>:roles`, and a machine user's
//! token carries none under the generic `urn:zitadel:iam:org:project:roles`.
//! The server reads the claim of each project its issuer is configured with
//! that the token names in `aud`, so each server here leaves `roles_claim`
//! at its default (ledger L-1596).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_test_tls::{Stream, pki};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde_json::{Value as Json, json};

#[path = "../../engram-oidc/tests/support/zitadel.rs"]
mod standin;

const FORBIDDEN: &str = "Neo.ClientError.Security.Forbidden";
const UNAUTHORIZED: &str = "Neo.ClientError.Security.Unauthorized";

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

// ─── The identity provider ──────────────────────────────────────────────────

/// A Zitadel machine user's key.
struct Machine {
    user_id: String,
    key_id: String,
    pem: String,
}

impl Machine {
    fn from_env(var: &str) -> Machine {
        Machine::from_json(var, &std::env::var(var).unwrap_or_else(|_| panic!("{var} is not set")))
    }

    /// The machine key `raw`, Zitadel's JSON form or its base64, read for
    /// `var`.
    fn from_json(var: &str, raw: &str) -> Machine {
        let text = if raw.trim_start().starts_with('{') {
            raw.to_string()
        } else {
            String::from_utf8(STANDARD.decode(raw.trim()).unwrap_or_else(|e| panic!("{var}: {e}")))
                .unwrap_or_else(|e| panic!("{var}: {e}"))
        };
        let v: Json = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{var}: {e}"));
        let field = |k: &str| v[k].as_str().unwrap_or_else(|| panic!("{var} has no {k}")).to_string();
        Machine {
            user_id: field("userId"),
            key_id: field("keyId"),
            pem: field("key"),
        }
    }
}

/// Access tokens from real password logins, keyed by account.
struct People {
    e2e: String,
    peer: String,
    collab: String,
    tenant: String,
}

/// What the identity provider's https endpoints are verified against.
enum Trust {
    /// The platform's roots, as the real Zitadel's are.
    Platform,
    /// The stand-in's own authority, this PEM file.
    Authority(PathBuf),
}

impl Trust {
    /// The `[[oidc.issuer]]` lines that verify the provider's endpoints so.
    fn lines(&self) -> String {
        match self {
            Trust::Platform => "system_roots = true\n".into(),
            Trust::Authority(ca) => format!("system_roots = false\nca = '{}'\n", ca.display()),
        }
    }
}

struct Zitadel {
    issuer: String,
    project: String,
    org: String,
    outsider_org: String,
    operator_org: String,
    admin: Machine,
    member: Machine,
    outsider: Machine,
    operator: Machine,
    people: Option<People>,
    trust: Trust,
    agent: ureq::Agent,
}

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

/// The real Zitadel `ENGRAM_TEST_ZITADEL_ISSUER` names, or the stand-in.
fn zitadel() -> Zitadel {
    match std::env::var("ENGRAM_TEST_ZITADEL_ISSUER") {
        Ok(issuer) => live(issuer.trim_end_matches('/').to_string()),
        Err(_) => {
            println!("NOTE: ENGRAM_TEST_ZITADEL_ISSUER is not set; running against the in-process stand-in");
            stand_in()
        }
    }
}

/// The stand-in this process shares, its identities as the Secret's are.
fn stand_in() -> Zitadel {
    let s = standin::Zitadel::shared();
    let machine = |name: &str| Machine::from_json(name, &s.machine(name).key_json());
    let trust = Trust::Authority(s.ca_file());
    let agent = agent(&trust);
    Zitadel {
        issuer: s.issuer(),
        project: standin::PROJECT.into(),
        org: standin::ORG.into(),
        outsider_org: standin::OUTSIDER_ORG.into(),
        operator_org: standin::OPERATOR_ORG.into(),
        admin: machine("admin"),
        member: machine("member"),
        outsider: machine("outsider"),
        operator: machine("operator"),
        people: Some(People {
            e2e: s.person_token("e2e"),
            peer: s.person_token("peer"),
            collab: s.person_token("collab"),
            tenant: s.person_token("tenant"),
        }),
        trust,
        agent,
    }
}

/// The real Zitadel at `issuer`, its identities from the environment.
fn live(issuer: String) -> Zitadel {
    // The tokens themselves, never a file of them: a message here names the
    // variable and what is wrong, and repeats nothing of its value.
    let people = std::env::var("ENGRAM_E2E_HUMAN_TOKENS").ok().and_then(|json| {
        let v: Json = serde_json::from_str(&json)
            .unwrap_or_else(|e| panic!("ENGRAM_E2E_HUMAN_TOKENS is not the JSON zitadel-login.mjs prints: {e}"));
        let t = |k: &str| {
            v[k].as_str()
                .unwrap_or_else(|| panic!("ENGRAM_E2E_HUMAN_TOKENS has no {k}"))
                .to_string()
        };
        let people = People {
            e2e: t("e2e"),
            peer: t("peer"),
            collab: t("collab"),
            tenant: t("tenant"),
        };
        // An hour-long token minted long ago is not a finding about the server.
        let fresh = [&people.e2e, &people.peer, &people.collab, &people.tenant]
            .iter()
            .all(|t| claims(t)["exp"].as_u64().is_some_and(|e| e > now() + 120));
        if !fresh {
            println!("NOTE: the people's tokens in ENGRAM_E2E_HUMAN_TOKENS expire within two minutes; mint them again");
        }
        fresh.then_some(people)
    });
    Zitadel {
        issuer,
        project: var("ENGRAM_E2E_PROJECT_ID"),
        org: var("ENGRAM_E2E_ORG_ID"),
        outsider_org: var("ENGRAM_E2E_OUTSIDER_ORG_ID"),
        operator_org: var("ENGRAM_E2E_OPERATOR_ORG_ID"),
        admin: Machine::from_env("ENGRAM_E2E_ADMIN_KEY"),
        member: Machine::from_env("ENGRAM_E2E_MEMBER_KEY"),
        outsider: Machine::from_env("ENGRAM_E2E_OUTSIDER_KEY"),
        operator: Machine::from_env("ENGRAM_E2E_OPERATOR_KEY"),
        people,
        trust: Trust::Platform,
        agent: agent(&Trust::Platform),
    }
}

/// HTTPS to the identity provider, verified as the server is configured to
/// verify it: through the platform's roots, or the stand-in's authority.
fn agent(trust: &Trust) -> ureq::Agent {
    let roots: Vec<_> = match trust {
        Trust::Platform => rustls_native_certs::load_native_certs()
            .certs
            .iter()
            .map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned())
            .collect(),
        Trust::Authority(ca) => {
            let pem = std::fs::read(ca).expect("the stand-in's authority");
            CertificateDer::pem_slice_iter(&pem)
                .map(|c| ureq::tls::Certificate::from_der(c.expect("a PEM certificate").as_ref()).to_owned())
                .collect()
        }
    };
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .root_certs(ureq::tls::RootCerts::Specific(Arc::new(roots)))
        .build();
    ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(Duration::from_secs(30)))
            .http_status_as_error(false)
            .build(),
    )
}

/// The scopes that put the project in `aud`, its roles in the token, and the
/// user's organisation beside them.
fn engram_scopes(z: &Zitadel) -> String {
    format!(
        "openid urn:zitadel:iam:org:project:id:{}:aud urn:zitadel:iam:org:projects:roles \
         urn:zitadel:iam:user:resourceowner",
        z.project
    )
}

/// An access token for `m` (RFC 7523: the key signs an assertion, Zitadel
/// answers with a JWT access token).
fn mint_scoped(z: &Zitadel, m: &Machine, scope: &str) -> String {
    let t = now();
    let header = jsonwebtoken::Header {
        alg: jsonwebtoken::Algorithm::RS256,
        kid: Some(m.key_id.clone()),
        ..Default::default()
    };
    let assertion = jsonwebtoken::encode(
        &header,
        &json!({ "iss": m.user_id, "sub": m.user_id, "aud": z.issuer, "iat": t, "exp": t + 300 }),
        &jsonwebtoken::EncodingKey::from_rsa_pem(m.pem.as_bytes()).expect("a machine key"),
    )
    .expect("sign the assertion");
    let mut r = z
        .agent
        .post(&format!("{}/oauth/v2/token", z.issuer))
        .send_form([
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("scope", scope),
            ("assertion", assertion.as_str()),
        ])
        .expect("the token endpoint answers");
    let ok = r.status().is_success();
    let body: Json = r.body_mut().read_json().expect("a JSON answer");
    assert!(ok, "the token endpoint refused {}: {body}", m.user_id);
    body["access_token"].as_str().expect("an access token").to_string()
}

fn mint(z: &Zitadel, m: &Machine) -> String {
    mint_scoped(z, m, &engram_scopes(z))
}

/// A token's claims, unverified — for asserting what Zitadel sent.
fn claims(token: &str) -> Json {
    let body = token.split('.').nth(1).expect("a JWT");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).expect("base64url")).expect("JSON claims")
}

/// The claim Zitadel carries `project`'s roles in, when the token asks for the
/// roles of the projects in its audience (`urn:zitadel:iam:org:projects:roles`).
/// The generic `urn:zitadel:iam:org:project:roles` is the roles of the
/// requesting client's own project, and a machine user's jwt-bearer token,
/// which no client of a project requests, carries none there.
fn project_roles_claim(project: &str) -> String {
    format!("urn:zitadel:iam:org:project:{project}:roles")
}

/// The role keys `c` carries for `project` as granted in `org`.
fn roles_in(c: &Json, project: &str, org: &str) -> Vec<String> {
    let mut out: Vec<String> = c[project_roles_claim(project).as_str()]
        .as_object()
        .map(|m| {
            m.iter()
                .filter(|(_, orgs)| orgs.get(org).is_some())
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// Whether `c` carries a method `StepUp::zitadel()` counts as strong.
fn strong(c: &Json) -> bool {
    let methods = engram_oidc::StepUp::zitadel().amr;
    c["amr"]
        .as_array()
        .is_some_and(|a| a.iter().filter_map(Json::as_str).any(|m| methods.contains(m)))
}

// ─── The server ─────────────────────────────────────────────────────────────

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let root = std::env::temp_dir().join(format!("engram-zitadel-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("data")).expect("dir");
        Scratch(root)
    }
    fn data(&self) -> PathBuf {
        self.0.join("data")
    }
    fn keys(&self) -> PathBuf {
        PathBuf::from(format!("{}.keys", self.data().display()))
    }
    /// A verifier file for the second operator's password, at test cost,
    /// as a configuration names it.
    fn verifier(&self) -> String {
        let phc = engram_authz::hash_password(SECOND_PASSWORD, &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
            .expect("hash");
        let dir = self.0.join("secrets");
        std::fs::create_dir_all(&dir).expect("dir");
        let p = dir.join(format!("{SECOND}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write");
        format!("'file:{}'", p.display())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        let _ = std::fs::remove_dir_all(self.keys());
    }
}

/// The second operator: a local security and key administrator, the
/// principal a `BIND ORG` or a `DESTROY KEYS` the operator asks for waits for
/// (remediation plan M13).
const SECOND: &str = "second-operator";
const SECOND_PASSWORD: &str = "pw";

/// The `[auth]` levers a run turns, and whether it encrypts at rest. Dual
/// control is not one of them: it stays on, as it ships.
#[derive(Clone, Copy)]
struct Settings {
    step_up: bool,
    max_lifetime_secs: u64,
    /// `None` leaves the default: on, for a fresh data directory.
    at_rest: Option<bool>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            step_up: true,
            max_lifetime_secs: 3600,
            at_rest: None,
        }
    }
}

/// The server serves TLS, as a deployment does, and the operators
/// administer over it.
fn config(z: &Zitadel, d: &Scratch, s: Settings) -> PathBuf {
    let mut text = format!(
        "[auth]\nadmin_step_up = {}\nmax_token_lifetime_secs = {}\n\n\
         [[auth.local]]\nsubject = \"{SECOND}\"\nverifier = {}\nrealms = []\nroles = [\"security_admin\", \"key_admin\"]\n\n\
         {}\n\
         [[namespace]]\nrealm = 7\nnamespace = 1\n\n[[namespace]]\nrealm = 8\nnamespace = 1\n\n\
         [[oidc.issuer]]\nissuer = \"{}\"\naudiences = [\"{}\"]\n{}admin_orgs = [\"{}\"]\n",
        s.step_up,
        s.max_lifetime_secs,
        d.verifier(),
        pki().tls_section(),
        z.issuer,
        z.project,
        z.trust.lines(),
        z.operator_org,
    );
    if let Some(on) = s.at_rest {
        text.push_str(&format!("\n[encryption]\nat_rest = {on}\n"));
    }
    let p = d.0.join("engram.toml");
    std::fs::write(&p, text).expect("write the configuration");
    p
}

/// A running server and what it says on stderr.
struct Server {
    child: Child,
    lines: Receiver<String>,
    said: Vec<String>,
    addr: SocketAddr,
}

impl Server {
    fn start(config: &Path, data: &Path) -> Server {
        let _ = std::fs::remove_file(data.join(engram_store::dirlock::LOCK_FILE));
        let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .arg("127.0.0.1:0")
            .arg("--data-dir")
            .arg(data)
            .arg("--config")
            .arg(config)
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn the server");
        let (tx, lines) = channel();
        let err = child.stderr.take().expect("stderr");
        std::thread::spawn(move || {
            for l in BufReader::new(err).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        let mut s = Server {
            child,
            lines,
            said: Vec::new(),
            addr: "127.0.0.1:1".parse().expect("addr"),
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        let line = loop {
            match s.lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(l) => {
                    s.said.push(l.clone());
                    if l.contains("listening on") {
                        break l;
                    }
                }
                Err(_) => {
                    let _ = s.child.kill();
                    panic!("the server never listened:\n{}", s.said.join("\n"));
                }
            }
        };
        s.addr = line.rsplit("://").next().expect("an address").trim().parse().expect("the address");
        s
    }

    /// The first line carrying `needle`, said already or within `within`.
    fn wait_for(&mut self, needle: &str, within: Duration) -> Option<String> {
        if let Some(l) = self.said.iter().find(|l| l.contains(needle)) {
            return Some(l.clone());
        }
        let deadline = Instant::now() + within;
        while let Ok(l) = self.lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            self.said.push(l.clone());
            if l.contains(needle) {
                return Some(l);
            }
        }
        None
    }

    fn kill(self) {
        drop(self);
        std::thread::sleep(Duration::from_millis(300));
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ─── Wire ───────────────────────────────────────────────────────────────────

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
    Pack::Value(Value::Map(
        pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
    ))
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn read_one(sock: &mut impl Read) -> (u8, Vec<Value>) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("chunk header");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return (tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect());
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

fn field(f: &[Value], key: &str) -> String {
    match f.first() {
        Some(Value::Map(m)) => match m.get(key) {
            Some(Value::Str(c)) => c.clone(),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

/// HELLO (naming `realm`, if any) and LOGON with a bearer token: the reply's
/// tag, its message, and the connection.
fn logon_in(addr: SocketAddr, token: &str, realm: Option<i64>) -> (u8, String, Stream) {
    logon_as(addr, &[("scheme", s("bearer")), ("credentials", s(token))], realm)
}

/// The second operator's session, logged on with its password.
fn second_session(addr: SocketAddr) -> Stream {
    let (tag, m, sock) = logon_as(
        addr,
        &[("scheme", s("basic")), ("principal", s(SECOND)), ("credentials", s(SECOND_PASSWORD))],
        None,
    );
    assert_eq!(tag, 0x70, "the second operator logs on: {m}");
    sock
}

/// HELLO (naming `realm`, if any) and LOGON with `auth`: the reply's tag,
/// its message, and the connection.
fn logon_as(addr: SocketAddr, auth: &[(&str, Value)], realm: Option<i64>) -> (u8, String, Stream) {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    let hello = match realm {
        Some(r) => map(&[("realm", Value::Int(r))]),
        None => map(&[]),
    };
    sock.write_all(&msg(0x01, vec![hello])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70);
    sock.write_all(&msg(0x6A, vec![map(auth)])).expect("logon");
    let (tag, f) = read_one(&mut sock);
    (tag, field(&f, "message"), sock)
}

fn logon(addr: SocketAddr, token: &str) -> (u8, String) {
    let (tag, m, _) = logon_in(addr, token, None);
    (tag, m)
}

fn session(addr: SocketAddr, token: &str, who: &str) -> Stream {
    let (tag, m, sock) = logon_in(addr, token, None);
    assert_eq!(tag, 0x70, "{who} logs on: {m}");
    sock
}

fn run(sock: &mut Stream, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_one(sock);
    if tag != 0x70 {
        let code = field(&f, "code");
        let _ = read_one(sock);
        sock.write_all(&msg(0x0F, vec![])).expect("reset");
        let _ = read_one(sock);
        return Err(code);
    }
    let mut rows = Vec::new();
    loop {
        let (tag, f) = read_one(sock);
        match tag {
            0x71 => rows.push(match f.into_iter().next() {
                Some(Value::List(l)) => l.to_vec(),
                other => panic!("{other:?}"),
            }),
            0x70 => return Ok(rows),
            other => panic!("unexpected 0x{other:02X}"),
        }
    }
}

fn ok(sock: &mut Stream, q: &str) -> Vec<Vec<Value>> {
    run(sock, q).unwrap_or_else(|c| panic!("{q}: {c}"))
}

fn refused(sock: &mut Stream, q: &str) -> String {
    match run(sock, q) {
        Ok(rows) => panic!("{q} was not refused: {rows:?}"),
        Err(c) => c,
    }
}

/// BEGIN an explicit transaction.
fn begin(sock: &mut Stream) {
    sock.write_all(&msg(0x11, vec![map(&[])])).expect("begin");
    let (tag, f) = read_one(sock);
    assert_eq!(tag, 0x70, "BEGIN: {f:?}");
}

/// COMMIT the transaction open on `sock`: the refusal's code, if it was
/// refused.
fn commit(sock: &mut Stream) -> Result<(), String> {
    sock.write_all(&msg(0x12, vec![])).expect("commit");
    match read_one(sock) {
        (0x70, _) => Ok(()),
        (_, f) => Err(field(&f, "code")),
    }
}

/// Whether a `SHOW PRIVILEGES` answer lists `entry` among a grant's
/// identities or conferrals.
fn lists(rows: &[Vec<Value>], entry: &str) -> bool {
    rows.iter().flatten().any(|v| matches!(v, Value::List(l) if l.contains(&s(entry))))
}

/// Every file under `dir`, recursively.
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(files(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// The files under `dirs` whose bytes contain `needle`, or its first half —
/// a value split across a block boundary still counts.
fn holding(dirs: &[PathBuf], needle: &str) -> Vec<PathBuf> {
    let half = &needle.as_bytes()[..needle.len() / 2];
    dirs.iter()
        .flat_map(|d| files(d))
        .filter(|p| std::fs::read(p).is_ok_and(|b| b.windows(half.len()).any(|w| w == half)))
        .collect()
}

/// `APPROVE REQUEST` of `id` by the second operator, which runs it.
fn approve(second: &mut Stream, id: &str) {
    let done = ok(second, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(done[0][1], s("executed"), "{done:?}");
}

/// `BIND ORG …` as the operator asks it and the second operator approves it:
/// a binding decides which realm a whole organisation reads, so it waits for
/// a second security administrator (remediation plan M13), and the operator
/// may not approve its own.
fn bind_org(op: &mut Stream, second: &mut Stream, q: &str) {
    let rows = ok(op, q);
    assert_eq!(
        rows.first().and_then(|r| r.get(1)),
        Some(&s("pending")),
        "a binding waits for a second security administrator: {rows:?}"
    );
    let Value::Str(id) = rows[0][0].clone() else {
        panic!("a request id: {rows:?}");
    };
    assert_eq!(
        refused(op, &format!("APPROVE REQUEST '{id}'")),
        FORBIDDEN,
        "the requester cannot approve its own binding"
    );
    approve(second, &id);
}

/// A server over `d` with `s`, provisioned: the operator binds both
/// organisations, the second operator approving each binding, and each
/// tenant's administrator defines what its realm's `reader` and `writer` may
/// do.
fn provisioned(z: &Zitadel, d: &Scratch, s: Settings, operator: &str, admin: &str, outsider: &str) -> Server {
    let srv = Server::start(&config(z, d, s), &d.data());
    let mut op = session(srv.addr, operator, "the operator");
    let mut second = second_session(srv.addr);
    for (org, realm) in [(&z.org, 7), (&z.outsider_org, 8)] {
        bind_org(&mut op, &mut second, &format!("BIND ORG '{org}' ISSUER '{}' TO REALM {realm}", z.issuer));
    }
    define_roles(srv.addr, admin, outsider);
    srv
}

/// Each tenant's administrator defines what its realm's `reader` and
/// `writer` may do.
fn define_roles(addr: SocketAddr, admin: &str, outsider: &str) {
    for (token, realm) in [(admin, 7), (outsider, 8)] {
        define_realm_roles(addr, token, realm);
    }
}

/// `realm`'s administrator, logged on with `token`, defines what the realm's
/// `reader` and `writer` may do.
fn define_realm_roles(addr: SocketAddr, token: &str, realm: u32) {
    let mut a = session(addr, token, "a tenant administrator");
    ok(&mut a, &format!("CREATE ROLE `reader:{realm}` FOR REALM {realm}"));
    ok(&mut a, &format!("CREATE ROLE `writer:{realm}` FOR REALM {realm}"));
    ok(&mut a, &format!("GRANT READ ON REALM {realm} TO `reader:{realm}`"));
    ok(&mut a, &format!("GRANT READ ON REALM {realm} TO `writer:{realm}`"));
    ok(&mut a, &format!("GRANT WRITE ON REALM {realm} TO `writer:{realm}`"));
}

/// Administration without step-up, as a machine-only deployment runs it, and
/// a maximum lifetime that admits Zitadel's machine tokens: `token`'s own,
/// or the default hour if it lives less.
fn machine_only(token: &str) -> Settings {
    let c = claims(token);
    let lifetime = c["exp"].as_u64().expect("exp") - c["iat"].as_u64().expect("iat");
    Settings {
        step_up: false,
        max_lifetime_secs: lifetime.max(3600),
        ..Settings::default()
    }
}

/// A configuration whose only administrators are single sign-on's: no local
/// account at all, a bootstrap token allowed, and the operator's
/// organisation listed in `admin_orgs` — or, for a control, not listed, so
/// the server has no security administrator. The server serves TLS, as a
/// deployment does: the operator administers, and the control presents its
/// bootstrap token, over it.
fn sso_only_config(z: &Zitadel, d: &Scratch, s: Settings, operator_listed: bool) -> PathBuf {
    let orgs = if operator_listed { format!("\"{}\"", z.operator_org) } else { String::new() };
    let text = format!(
        "[auth]\nadmin_step_up = {}\nmax_token_lifetime_secs = {}\nbootstrap_minutes = 5\n\n\
         {}\n\
         [[namespace]]\nrealm = 7\nnamespace = 1\n\n\
         [[oidc.issuer]]\nissuer = \"{}\"\naudiences = [\"{}\"]\n{}admin_orgs = [{orgs}]\n",
        s.step_up,
        s.max_lifetime_secs,
        pki().tls_section(),
        z.issuer,
        z.project,
        z.trust.lines(),
    );
    let p = d.0.join("engram.toml");
    std::fs::write(&p, text).expect("write the configuration");
    p
}

fn marker(tag: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    format!("zmk{tag}{nanos:x}{:x}", std::process::id())
}

fn plans(sock: &mut Stream) -> Vec<Vec<Value>> {
    ok(sock, "MATCH (p:Plan) WHERE p.v IN ['e2e', 'outsider'] RETURN DISTINCT p.v ORDER BY p.v")
}

#[test]
fn single_sign_on_against_a_real_zitadel_keeps_each_organisation_in_its_own_realm() {
    let z = zitadel();

    // ── What Zitadel actually sends ─────────────────────────────────────────
    let operator = mint(&z, &z.operator);
    let admin = mint(&z, &z.admin);
    let member = mint(&z, &z.member);
    let outsider = mint(&z, &z.outsider);
    let (co, ca, cm, cx) = (claims(&operator), claims(&admin), claims(&member), claims(&outsider));
    for (who, c, org, want) in [
        ("operator", &co, &z.operator_org, vec!["auditor", "key_admin", "security_admin"]),
        ("admin", &ca, &z.org, vec!["tenant_admin"]),
        ("member", &cm, &z.org, vec!["reader", "writer"]),
        ("outsider", &cx, &z.outsider_org, vec!["reader", "tenant_admin", "writer"]),
    ] {
        assert_eq!(c["iss"], json!(z.issuer), "{c}");
        assert_eq!(c["urn:zitadel:iam:user:resourceowner:id"], json!(org), "the organisation claim: {c}");
        assert!(
            c["aud"].as_array().is_some_and(|a| a.contains(&json!(z.project))),
            "the project is in the audience: {c}"
        );
        assert_eq!(roles_in(c, &z.project, org), want, "roles granted in the token's own organisation: {c}");
        // Each machine token's roles are under the project's own claim alone,
        // so its binding below shows which claim the server's default read:
        // printed per token, role keys only, and held for all four (L-1699).
        let generic = &c["urn:zitadel:iam:org:project:roles"];
        let keys: Option<Vec<&String>> = generic.as_object().map(|m| m.keys().collect());
        println!(
            "observed: the {who}'s machine token carries roles {want:?} under {}, and role keys {keys:?} under the \
             generic urn:zitadel:iam:org:project:roles",
            project_roles_claim(&z.project),
        );
        assert!(generic.is_null(), "the {who}'s machine token carries no generic roles claim: {c}");
    }
    let lifetime = co["exp"].as_u64().expect("exp") - co["iat"].as_u64().expect("iat");
    println!("observed: a machine token lives {lifetime}s and carries amr {}", co["amr"]);

    // ── The defaults: step-up on, an hour's maximum lifetime ────────────────
    let d = Scratch::new("defaults");
    let mut srv = Server::start(&config(&z, &d, Settings::default()), &d.data());
    if lifetime > 3600 {
        let (tag, m) = logon(srv.addr, &operator);
        assert_eq!(tag, 0x7F, "a {lifetime}s token outlives the default hour and is refused");
        println!("observed: the default maximum refuses Zitadel's {lifetime}s token: {m}");
        srv.kill();
        let s = Settings {
            max_lifetime_secs: lifetime,
            ..Settings::default()
        };
        srv = Server::start(&config(&z, &d, s), &d.data());
    }
    let mut op = session(srv.addr, &operator, "the operator");
    if strong(&co) {
        ok(&mut op, "SHOW ROLES");
    } else {
        assert_eq!(
            refused(&mut op, "SHOW ROLES"),
            FORBIDDEN,
            "a token with no strong amr is no step-up, whatever roles it holds"
        );
    }
    // A token for another audience, and a forged one, never log on.
    let elsewhere = mint_scoped(&z, &z.member, "openid urn:zitadel:iam:user:resourceowner");
    assert!(
        !claims(&elsewhere)["aud"].as_array().is_some_and(|a| a.contains(&json!(z.project))),
        "the control token must lack the project audience"
    );
    assert_eq!(logon(srv.addr, &elsewhere).0, 0x7F, "a token for another audience");
    let mut forged = member.clone();
    let last = forged.pop().expect("a signature");
    forged.push(if last == 'A' { 'B' } else { 'A' });
    assert_eq!(logon(srv.addr, &forged).0, 0x7F, "a token whose signature was altered");
    assert_eq!(logon(srv.addr, "not.a.token").0, 0x7F, "a malformed token");
    srv.kill();

    // ── Administration without step-up, as a machine-only deployment runs it
    let d = Scratch::new("sso");
    let lax = Settings {
        step_up: false,
        max_lifetime_secs: lifetime.max(3600),
        ..Settings::default()
    };
    let cfg = config(&z, &d, lax);
    let mut srv = Server::start(&cfg, &d.data());
    // Said with the configuration, once the listener is bound.
    assert!(
        srv.wait_for("admin_step_up = false", Duration::from_secs(30)).is_some(),
        "turning step-up off is reported at boot: {:?}",
        srv.said
    );
    // Until its organisation is bound, a member belongs to no realm.
    assert_eq!(logon(srv.addr, &member).0, 0x7F, "an unbound organisation reads nothing");
    // With dual control on, as it ships, the operator's binding is a
    // request: it binds nothing until the second operator approves it.
    let mut op = session(srv.addr, &operator, "the operator");
    let mut second = second_session(srv.addr);
    let rows = ok(&mut op, &format!("BIND ORG '{}' ISSUER '{}' TO REALM 7", z.org, z.issuer));
    assert_eq!(rows[0][1], s("pending"), "a binding waits for a second security administrator: {rows:?}");
    let Value::Str(id) = rows[0][0].clone() else {
        panic!("a request id: {rows:?}");
    };
    assert_eq!(
        refused(&mut op, &format!("APPROVE REQUEST '{id}'")),
        FORBIDDEN,
        "the requester cannot approve its own binding"
    );
    assert_eq!(logon(srv.addr, &member).0, 0x7F, "a requested binding binds nothing");
    approve(&mut second, &id);
    bind_org(&mut op, &mut second, &format!("BIND ORG '{}' ISSUER '{}' TO REALM 8", z.outsider_org, z.issuer));
    define_roles(srv.addr, &admin, &outsider);

    let mut adm = session(srv.addr, &admin, "the tenant administrator");
    assert_eq!(
        refused(&mut adm, "GRANT READ ON REALM 8 TO `reader:7`"),
        FORBIDDEN,
        "a tenant administrator grants nothing in another realm"
    );
    assert_eq!(
        refused(&mut adm, &format!("BIND ORG '{}' ISSUER '{}' TO REALM 7", z.outsider_org, z.issuer)),
        FORBIDDEN,
        "nor binds an organisation: that is a server right"
    );
    assert_eq!(
        refused(&mut adm, "MATCH (n) RETURN count(n)"),
        FORBIDDEN,
        "and administering a realm is not reading it"
    );
    let mut out_admin = session(srv.addr, &outsider, "the outsider");
    // A tenant's token confers no server right: its administrator reviews
    // its own realm's privileges (remediation plan M14), and no other's.
    let review = ok(&mut out_admin, "SHOW PRIVILEGES");
    assert!(
        !review.is_empty() && review.iter().all(|r| r.get(3) == Some(&s("realm 8"))),
        "the outsider's administrator reviews realm 8 alone: {review:?}"
    );
    assert_eq!(
        refused(&mut out_admin, "SHOW PRIVILEGES ON REALM 7"),
        FORBIDDEN,
        "a tenant's token confers no server right"
    );

    // Each tenant writes a value no file may hold, and reads only its own.
    let (m7, m8) = (marker("seven"), marker("eight"));
    let mut mem = session(srv.addr, &member, "the member");
    ok(&mut mem, &format!("CREATE (:Plan {{v: 'e2e', marker: '{m7}'}})"));
    ok(&mut out_admin, &format!("CREATE (:Plan {{v: 'outsider', marker: '{m8}'}})"));
    assert_eq!(plans(&mut mem), vec![vec![s("e2e")]]);
    assert_eq!(plans(&mut out_admin), vec![vec![s("outsider")]]);
    let (tag, m, _) = logon_in(srv.addr, &member, Some(8));
    assert_eq!(tag, 0x7F, "a token naming the other tenant's realm in HELLO is refused: {m}");
    assert!(run(&mut op, "MATCH (n) RETURN count(n)").is_err(), "the operator reads no tenant's data");

    // ── The people: real password logins ────────────────────────────────────
    match &z.people {
        None => println!("NOTE: ENGRAM_E2E_HUMAN_TOKENS is not set; the password logins are not exercised"),
        Some(p) => {
            for (who, t) in [("e2e", &p.e2e), ("peer", &p.peer), ("collab", &p.collab), ("tenant", &p.tenant)] {
                let c = claims(t);
                println!("observed: {who}'s password login carries amr {}", c["amr"]);
                // Where a person's roles arrive, which the server's default
                // reads (the project's own claim) and which it does not (the
                // generic one, the login client's project's): role keys only.
                let org = c["urn:zitadel:iam:user:resourceowner:id"].as_str().unwrap_or_default();
                let generic: Vec<&String> = c["urn:zitadel:iam:org:project:roles"]
                    .as_object()
                    .map(|m| m.keys().collect())
                    .unwrap_or_default();
                println!(
                    "observed: {who}'s password login carries roles {:?} under {}, and role keys {generic:?} under \
                     the generic urn:zitadel:iam:org:project:roles",
                    roles_in(&c, &z.project, org),
                    project_roles_claim(&z.project),
                );
                assert!(!strong(&c), "a password alone is no step-up: {who}'s amr is {}", c["amr"]);
            }
            let mut e2e = session(srv.addr, &p.e2e, "e2e");
            ok(&mut e2e, "CREATE (:Plan {v: 'e2e'})");
            assert_eq!(plans(&mut e2e), vec![vec![s("e2e")]]);
            let mut peer = session(srv.addr, &p.peer, "e2e-peer");
            assert_eq!(plans(&mut peer), vec![vec![s("e2e")]], "a reader reads");
            assert_eq!(refused(&mut peer, "CREATE (:Plan {v: 'e2e'})"), FORBIDDEN, "and does not write");
            match logon_in(srv.addr, &p.collab, None) {
                (0x70, _, mut collab) => {
                    assert_eq!(refused(&mut collab, "MATCH (n) RETURN count(n)"), FORBIDDEN, "no grant, no read")
                }
                (_, m, _) => println!("observed: a person with no grant is refused at LOGON: {m}"),
            }
            let mut tenant = session(srv.addr, &p.tenant, "e2e-tenant");
            assert_eq!(plans(&mut tenant), vec![vec![s("outsider")]], "the outsider's person reads its own realm");
            let (tag, _, _) = logon_in(srv.addr, &p.tenant, Some(7));
            assert_eq!(tag, 0x7F, "and cannot name the other");
        }
    }

    // ── Revocation reaches tokens Zitadel already issued ────────────────────
    // Seconds either side, because a token's `iat` is Zitadel's clock and
    // the revocation's is this machine's.
    let before = mint(&z, &z.member);
    std::thread::sleep(Duration::from_secs(3));
    ok(&mut op, &format!("REVOKE SESSIONS FOR USER '{}' ISSUER '{}'", z.member.user_id, z.issuer));
    assert_eq!(refused(&mut mem, "RETURN 1"), UNAUTHORIZED, "the open session");
    assert_eq!(logon(srv.addr, &before).0, 0x7F, "a token issued before the revocation");
    std::thread::sleep(Duration::from_secs(3));
    let after = mint(&z, &z.member);
    let mut mem = session(srv.addr, &after, "the member, after");
    assert_eq!(plans(&mut mem), vec![vec![s("e2e")]], "a token issued after it");

    // ── Dual control: one key administrator's word is a request ────────────
    let rows = ok(&mut op, "DESTROY KEYS FOR REALM 8");
    assert_eq!(rows[0][1], s("pending"), "{rows:?}");
    let Value::Str(shred) = rows[0][0].clone() else {
        panic!("a request id: {rows:?}");
    };
    assert_eq!(
        refused(&mut op, &format!("APPROVE REQUEST '{shred}'")),
        FORBIDDEN,
        "the requester cannot approve its own shred"
    );
    assert_eq!(plans(&mut out_admin), vec![vec![s("outsider")]], "nothing is destroyed yet");
    drop((adm, out_admin, mem, op, second));
    srv.kill();

    // ── At rest: neither tenant's value is on any disk surface ─────────────
    let surfaces = [d.data(), d.keys()];
    assert!(holding(&surfaces, &m7).is_empty(), "realm 7's value on disk: {:?}", holding(&surfaces, &m7));
    assert!(holding(&surfaces, &m8).is_empty(), "realm 8's value on disk: {:?}", holding(&surfaces, &m8));

    // The catalogue survives a restart, and the requested shred with it: the
    // second operator's approval is the shred.
    let srv = Server::start(&cfg, &d.data());
    let mut mem = session(srv.addr, &mint(&z, &z.member), "the member, restarted");
    assert_eq!(plans(&mut mem), vec![vec![s("e2e")]], "the bindings and grants survived the restart");
    let mut second = second_session(srv.addr);
    approve(&mut second, &shred);
    match logon_in(srv.addr, &mint(&z, &z.outsider), None) {
        (0x70, _, mut x) => assert!(run(&mut x, "MATCH (p:Plan) RETURN p.v").is_err(), "realm 8 is shredded"),
        (_, m, _) => println!("observed: a shredded realm's member is refused at LOGON: {m}"),
    }
    assert_eq!(plans(&mut mem), vec![vec![s("e2e")]], "and realm 7 is untouched");
    drop((mem, second));
    srv.kill();

    // ── The control: the same writes in plaintext must be found ────────────
    let c = Scratch::new("plain");
    let (operator, admin, outsider) = (mint(&z, &z.operator), mint(&z, &z.admin), mint(&z, &z.outsider));
    let plain = Settings {
        at_rest: Some(false),
        ..lax
    };
    let srv = provisioned(&z, &c, plain, &operator, &admin, &outsider);
    let mc = marker("control");
    let mut mem = session(srv.addr, &mint(&z, &z.member), "the member, in plaintext");
    ok(&mut mem, &format!("CREATE (:Plan {{v: 'e2e', marker: '{mc}'}})"));
    drop(mem);
    srv.kill();
    assert!(
        !holding(&[c.data(), c.keys()], &mc).is_empty(),
        "the control was not found — a plaintext server must hold its value on disk, or the scan \
         above proves nothing"
    );
}

/// An organisation's binding reaches the sessions its members already hold
/// (remediation plan M5), with the tokens Zitadel issues: a session keeps the
/// organisation its token named, and its realm is that organisation's
/// binding at every statement, not the binding at its LOGON. Unbinding the
/// member's organisation ends its open session at the next statement and
/// refuses the COMMIT of a transaction it had open, of which nothing is
/// published; bound to another realm, its sessions in the realm it left end
/// too.
#[test]
fn unbinding_an_organisation_ends_its_members_open_sessions_at_the_next_statement() {
    let z = zitadel();
    let (operator, admin, member) = (mint(&z, &z.operator), mint(&z, &z.admin), mint(&z, &z.member));
    let d = Scratch::new("unbind");
    let srv = Server::start(&config(&z, &d, machine_only(&operator)), &d.data());
    let mut op = session(srv.addr, &operator, "the operator");
    let mut second = second_session(srv.addr);
    let bind = format!("BIND ORG '{}' ISSUER '{}' TO REALM 7", z.org, z.issuer);
    bind_org(&mut op, &mut second, &bind);
    define_realm_roles(srv.addr, &admin, 7);

    // Two sessions of the member's, one with a write buffered in an open
    // transaction.
    let mut open = session(srv.addr, &member, "the member");
    ok(&mut open, "CREATE (:Kept {v: 1})");
    let mut txn = session(srv.addr, &member, "the member, in a transaction");
    begin(&mut txn);
    ok(&mut txn, "CREATE (:Buffered {v: 1})");

    // An unbinding leaves the organisation in no realm: it only takes access
    // away, so it runs on the operator's word.
    ok(&mut op, &format!("UNBIND ORG '{}' ISSUER '{}'", z.org, z.issuer));
    assert_eq!(
        refused(&mut open, "MATCH (k:Kept) RETURN count(k)"),
        UNAUTHORIZED,
        "a session of an unbound organisation read its old realm"
    );
    assert_eq!(commit(&mut txn), Err(UNAUTHORIZED.to_string()), "a COMMIT after the unbinding");
    assert_eq!(logon(srv.addr, &member).0, 0x7F, "and a new LOGON finds no realm");

    // Bound again, the member logs on again — and nothing of the refused
    // COMMIT was published, while the write made before the unbinding stands.
    bind_org(&mut op, &mut second, &bind);
    let mut again = session(srv.addr, &mint(&z, &z.member), "the member, bound again");
    assert_eq!(ok(&mut again, "MATCH (b:Buffered) RETURN count(b)"), vec![vec![Value::Int(0)]]);
    assert_eq!(ok(&mut again, "MATCH (k:Kept) RETURN count(k)"), vec![vec![Value::Int(1)]]);
    // Moved to another realm, its sessions in the realm it left end too.
    bind_org(&mut op, &mut second, &format!("BIND ORG '{}' ISSUER '{}' TO REALM 8", z.org, z.issuer));
    assert_eq!(
        refused(&mut again, "MATCH (k:Kept) RETURN count(k)"),
        UNAUTHORIZED,
        "a session of an organisation moved to another realm read the realm it left"
    );
}

/// A complete access review (remediation plan M14), of the roles Zitadel's
/// own tokens confer: under single sign-on a token's role keys are where most
/// roles come from, so `SHOW PRIVILEGES` names, beside each grant of realm 7,
/// the organisation bound to the realm whose tokens confer the grant's role,
/// and by which role key — `token <issuer> organisation <org> role key <k>`
/// for each role key a real member's token carries — in the security
/// administrator's review and in the realm's own administrator's alike. The
/// other organisation, bound to realm 8, carries the same role keys and is
/// named in neither review of realm 7.
#[test]
fn show_privileges_names_the_roles_a_zitadel_token_confers() {
    let z = zitadel();
    let (operator, admin, outsider, member) =
        (mint(&z, &z.operator), mint(&z, &z.admin), mint(&z, &z.outsider), mint(&z, &z.member));
    let d = Scratch::new("review");
    let srv = provisioned(&z, &d, machine_only(&operator), &operator, &admin, &outsider);
    // The role keys Zitadel put in the member's token for its own
    // organisation, and the proof that they confer realm 7's roles of their
    // names: the member writes and reads there.
    let keys = roles_in(&claims(&member), &z.project, &z.org);
    assert!(!keys.is_empty(), "the member's token carries no role key: {}", claims(&member));
    let mut mem = session(srv.addr, &member, "the member");
    ok(&mut mem, "CREATE (:Plan {v: 'e2e'})");
    assert_eq!(plans(&mut mem), vec![vec![s("e2e")]]);

    let mut op = session(srv.addr, &operator, "the operator");
    let mut adm = session(srv.addr, &admin, "realm 7's administrator");
    for (who, sock) in [("the security administrator", &mut op), ("realm 7's administrator", &mut adm)] {
        let review = ok(sock, "SHOW PRIVILEGES ON REALM 7");
        for k in &keys {
            let conferred = format!("token {} organisation {} role key {k}", z.issuer, z.org);
            assert!(
                lists(&review, &conferred),
                "{who}'s review does not say a token confers `{k}:7` ({conferred}): {review:?}"
            );
            let of_role = ok(sock, &format!("SHOW PRIVILEGES FOR ROLE `{k}:7`"));
            assert!(lists(&of_role, &conferred), "{who}, the review of `{k}:7`: {of_role:?}");
        }
        let elsewhere = |v: &Value| matches!(v, Value::Str(t) if t.contains(&z.outsider_org));
        assert!(
            !review.iter().flatten().any(|v| matches!(v, Value::List(l) if l.iter().any(elsewhere))),
            "{who}'s review of realm 7 names the organisation bound to realm 8: {review:?}"
        );
    }
}

/// The bootstrap token follows the actual security administrators
/// (remediation plan L3): a server whose only security administrators are
/// the operator organisation's — its tokens carry the server's roles because
/// `admin_orgs` lists it — mints no bootstrap token, and the operator's real
/// token administers it. Against a control that must mint one: the same
/// server with the organisation unlisted has no security administrator at
/// all, so the absence above is the listing's doing, not a boot that mints
/// nothing.
#[test]
fn an_administrator_from_zitadel_suppresses_the_bootstrap_token() {
    let z = zitadel();
    let operator = mint(&z, &z.operator);
    let lax = machine_only(&operator);

    // The control: nobody administers, so a token is minted beside the
    // configuration, and it opens a session.
    let c = Scratch::new("bootstrap-control");
    let mut srv = Server::start(&sso_only_config(&z, &c, lax, false), &c.data());
    let file = c.0.join("engram.bootstrap-token");
    let line = srv.wait_for("bootstrap token was minted", Duration::from_secs(30));
    assert!(
        line.as_ref().is_some_and(|l| l.contains(&file.display().to_string())),
        "the control minted no bootstrap token, so the check below proves nothing: {:?}",
        srv.said
    );
    assert_eq!(logon(srv.addr, &operator).0, 0x7F, "an unlisted organisation's token administers nothing");
    let token = std::fs::read_to_string(&file).expect("the control's token file").trim().to_string();
    let (tag, m, _) = logon_as(
        srv.addr,
        &[("scheme", s("basic")), ("principal", s(engram_authz::BOOTSTRAP_PRINCIPAL)), ("credentials", s(&token))],
        None,
    );
    assert_eq!(tag, 0x70, "the control's token opens a session: {m}");
    srv.kill();

    // Listed: the operator logs on and administers, and nothing was minted.
    // A LOGON is answered only once the boot has decided on the token.
    let d = Scratch::new("bootstrap");
    let mut srv = Server::start(&sso_only_config(&z, &d, lax, true), &d.data());
    let mut op = session(srv.addr, &operator, "the operator");
    ok(&mut op, "SHOW ROLES");
    let said = srv.wait_for("no security administrator exists", Duration::from_secs(1));
    assert!(
        said.is_none(),
        "a server whose security administrators come from admin_orgs said it has none: {said:?}"
    );
    let file = d.0.join("engram.bootstrap-token");
    assert!(!file.exists(), "a bootstrap token was minted beside a configuration naming admin_orgs: {}", file.display());
    drop(op);
    srv.kill();
}
