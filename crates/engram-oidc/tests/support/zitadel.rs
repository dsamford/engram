//! A Zitadel stand-in, in process, over https on loopback (ledger L-1175):
//! discovery, the key set, and the token endpoint's jwt-bearer grant
//! (RFC 7523) for machine users, answered with RS256 access tokens shaped as
//! Zitadel's — `aud` carrying the project when the project's audience scope
//! is asked, the project's roles keyed role → {organisation id: its domain}
//! when the roles scope is, and the user's organisation when the resource
//! owner's scope is.
//!
//! The shape is what the live run of 2026-10-17 read from the real one's
//! tokens (remediation plan EXIT.7). The roles are under the project's own
//! claim, `urn:zitadel:iam:org:project:<project id>:roles`, which the
//! server reads by default, and nothing is under the generic
//! `urn:zitadel:iam:org:project:roles`, which a machine user's token never
//! carried. No token carries
//! `amr`: neither a machine user's nor a password login's did. A machine
//! user's token names the machine user as its `client_id`.
//!
//! It holds the identities the `engram-e2e-identities` Secret names: three
//! organisations — a tenant, an outsider and the operator's — the project,
//! and four machine users with a key each, in Zitadel's JSON form: the
//! tenant's administrator and member, the outsider's administrator, and the
//! operator. And the people whose password logins the live run takes from
//! `tests/live/zitadel-login.mjs`, through the login application.
//!
//! `single_sign_on_against_zitadel` runs against it whenever no live issuer
//! is named, so its assertions are checked in every run of the server's
//! suite, and against the real Zitadel when the owner names one. What only
//! the real one shows is that Zitadel still sends this shape.
//!
//! Its RSA keys are made per run, so no private key is checked in: two
//! 1024-bit primes a key, each found by trial division and Miller–Rabin over
//! random odd numbers. A test key: nothing here is constant-time.
//!
//! Test code only; the server's tests include the file by path.

#![allow(dead_code, clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use num_bigint::BigUint;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};

/// The project whose audience and roles the tokens carry.
pub const PROJECT: &str = "300000000000000201";
/// The tenant's organisation.
pub const ORG: &str = "300000000000000101";
/// Another tenant's organisation.
pub const OUTSIDER_ORG: &str = "300000000000000102";
/// The operator's organisation.
pub const OPERATOR_ORG: &str = "300000000000000103";
/// The application Zitadel names in `aud` beside the project, and alone when
/// the project's audience is not asked for: the people's login application,
/// their tokens' `client_id`.
const CLIENT: &str = "300000000000000999";
/// How long an access token lives: twelve hours, Zitadel's default.
pub const LIFETIME_SECS: u64 = 43_200;
/// The key id of the stand-in's signing key.
const SIGNING_KID: &str = "standin-1";

/// The machine users: name, organisation, the project's roles granted to it
/// there.
const MACHINES: [(&str, &str, &[&str]); 4] = [
    ("admin", ORG, &["tenant_admin"]),
    ("member", ORG, &["reader", "writer"]),
    ("outsider", OUTSIDER_ORG, &["reader", "tenant_admin", "writer"]),
    ("operator", OPERATOR_ORG, &["auditor", "key_admin", "security_admin"]),
];

/// The people, as the live run's password logins: name, organisation, roles.
const PEOPLE: [(&str, &str, &[&str]); 4] = [
    ("e2e", ORG, &["reader", "writer"]),
    ("peer", ORG, &["reader"]),
    ("collab", ORG, &[]),
    ("tenant", OUTSIDER_ORG, &["reader"]),
];

// ─── RSA, made per run ──────────────────────────────────────────────────────

/// An RSA key pair: its public numbers, and its private key as PKCS#1 DER.
struct Rsa {
    n: BigUint,
    e: BigUint,
    der: Vec<u8>,
}

impl Rsa {
    /// A new 2048-bit key with public exponent 65537.
    fn generate(rng: &SystemRandom) -> Rsa {
        let small = small_primes(2000);
        let e = BigUint::from(65_537u32);
        let one = BigUint::from(1u32);
        loop {
            let (a, b) = (prime(1024, rng, &small), prime(1024, rng, &small));
            if a == b {
                continue;
            }
            // PKCS#1 keeps p the larger, as the parser that signs expects.
            let (p, q) = if a > b { (a, b) } else { (b, a) };
            let n = &p * &q;
            if n.bits() != 2048 {
                continue;
            }
            let (p1, q1) = (&p - &one, &q - &one);
            let Some(d) = e.modinv(&(&p1 * &q1)) else { continue };
            let Some(qinv) = q.modinv(&p) else { continue };
            let (dp, dq) = (&d % &p1, &d % &q1);
            let mut body = Vec::new();
            for v in [&BigUint::from(0u32), &n, &e, &d, &p, &q, &dp, &dq, &qinv] {
                der_uint(v, &mut body);
            }
            let mut der = vec![0x30];
            der_len(body.len(), &mut der);
            der.extend(body);
            return Rsa { n, e, der };
        }
    }

    /// The private key as PEM, as a Zitadel machine key's `key` holds it.
    fn pem(&self) -> String {
        let b64 = STANDARD.encode(&self.der);
        let mut out = String::from("-----BEGIN RSA PRIVATE KEY-----\n");
        for line in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
            out.push('\n');
        }
        out.push_str("-----END RSA PRIVATE KEY-----\n");
        out
    }

    fn encoding(&self) -> EncodingKey {
        EncodingKey::from_rsa_der(&self.der)
    }

    fn decoding(&self) -> DecodingKey {
        DecodingKey::from_rsa_components(&b64u(&self.n), &b64u(&self.e)).expect("the public numbers")
    }

    /// The public key, as the key set publishes it under `kid`.
    fn jwk(&self, kid: &str) -> Value {
        json!({ "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": b64u(&self.n), "e": b64u(&self.e) })
    }
}

fn b64u(v: &BigUint) -> String {
    URL_SAFE_NO_PAD.encode(v.to_bytes_be())
}

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
}

fn der_uint(v: &BigUint, out: &mut Vec<u8>) {
    let mut bytes = v.to_bytes_be();
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    out.push(0x02);
    der_len(bytes.len(), out);
    out.extend(bytes);
}

/// The primes below `below`, by a sieve.
fn small_primes(below: usize) -> Vec<u32> {
    let mut composite = vec![false; below];
    let mut out = Vec::new();
    let mut i = 2;
    while i < below {
        if !composite[i] {
            out.push(i as u32);
            let mut j = i * i;
            while j < below {
                composite[j] = true;
                j += i;
            }
        }
        i += 1;
    }
    out
}

/// A random number of exactly `bits` bits, its top two bits and its lowest
/// set: odd, and the product of two of them has twice their bits.
fn random_odd(bits: usize, rng: &SystemRandom) -> BigUint {
    let mut bytes = vec![0u8; bits / 8];
    rng.fill(&mut bytes).expect("the system's random numbers");
    bytes[0] |= 0xC0;
    let last = bytes.len() - 1;
    bytes[last] |= 1;
    BigUint::from_bytes_be(&bytes)
}

/// A prime of `bits` bits that 65537 does not divide one less than.
fn prime(bits: usize, rng: &SystemRandom, small: &[u32]) -> BigUint {
    let e = BigUint::from(65_537u32);
    let one = BigUint::from(1u32);
    loop {
        let c = random_odd(bits, rng);
        if (&c % &e) != one && probably_prime(&c, rng, small) {
            return c;
        }
    }
}

/// Trial division by `small`, then Miller–Rabin with 24 random bases: a
/// composite passes with a probability below 2^-48, far below any run's
/// worry, and a key from one would fail to sign, not sign wrongly.
fn probably_prime(n: &BigUint, rng: &SystemRandom, small: &[u32]) -> bool {
    let zero = BigUint::from(0u32);
    for &p in small {
        let p = BigUint::from(p);
        if (n % &p) == zero {
            return *n == p;
        }
    }
    let one = BigUint::from(1u32);
    let two = BigUint::from(2u32);
    let n1 = n - &one;
    let s = n1.trailing_zeros().expect("n - 1 is even and not zero");
    let d = &n1 >> s;
    let three = BigUint::from(3u32);
    'witness: for _ in 0..24 {
        let a = random_odd(n.bits() as usize - (n.bits() as usize % 8), rng) % (n - &three) + &two;
        let mut x = a.modpow(&d, n);
        if x == one || x == n1 {
            continue;
        }
        for _ in 1..s {
            x = x.modpow(&two, n);
            if x == n1 {
                continue 'witness;
            }
        }
        return false;
    }
    true
}

// ─── The identities ─────────────────────────────────────────────────────────

/// A machine user, and its key in Zitadel's JSON form.
pub struct Machine {
    /// Its name among the four.
    pub name: &'static str,
    /// Its user id: `iss` and `sub` of the assertions it signs.
    pub user_id: String,
    /// Its key's id: `kid` of the assertions it signs.
    pub key_id: String,
    org: &'static str,
    roles: &'static [&'static str],
    key: Rsa,
}

impl Machine {
    /// Its key as Zitadel's JSON machine key: `{"type", "keyId", "key", "userId"}`.
    pub fn key_json(&self) -> String {
        json!({ "type": "serviceaccount", "keyId": self.key_id, "key": self.key.pem(), "userId": self.user_id })
            .to_string()
    }
}

struct State {
    issuer: String,
    signing: Rsa,
    machines: Vec<Machine>,
    /// Every request, `METHOD path`, in order.
    asked: Mutex<Vec<String>>,
}

/// A running stand-in.
pub struct Zitadel {
    addr: SocketAddr,
    authority: Arc<engram_test_tls::Authority>,
    state: Arc<State>,
}

impl Zitadel {
    /// The stand-in this process shares: started at the first ask, its keys
    /// made once, as a real provider's are.
    pub fn shared() -> &'static Zitadel {
        static SHARED: OnceLock<Zitadel> = OnceLock::new();
        SHARED.get_or_init(Zitadel::start)
    }

    /// Start one, over https under a certificate of an authority of its own.
    pub fn start() -> Zitadel {
        let rng = SystemRandom::new();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let issuer = format!("https://{addr}");
        let machines = MACHINES
            .iter()
            .enumerate()
            .map(|(i, &(name, org, roles))| Machine {
                name,
                user_id: format!("30000000000000030{i}"),
                key_id: format!("30000000000000040{i}"),
                org,
                roles,
                key: Rsa::generate(&rng),
            })
            .collect();
        let state = Arc::new(State {
            issuer,
            signing: Rsa::generate(&rng),
            machines,
            asked: Mutex::new(Vec::new()),
        });
        let authority = Arc::new(engram_test_tls::Authority::new("the Zitadel stand-in's authority"));
        let (st, tls) = (Arc::clone(&state), Arc::clone(&authority));
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(conn) = conn else { continue };
                let (st, tls) = (Arc::clone(&st), Arc::clone(&tls));
                std::thread::spawn(move || {
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(10)));
                    if let Ok(conn) = tls.accept(conn) {
                        serve(conn, &st);
                    }
                });
            }
        });
        Zitadel { addr, authority, state }
    }

    /// The issuer: `https://127.0.0.1:<port>`, which is also `iss`.
    pub fn issuer(&self) -> String {
        self.state.issuer.clone()
    }

    /// The authority its https endpoints are verified against, as a PEM file.
    pub fn ca_file(&self) -> PathBuf {
        self.authority.ca_file()
    }

    /// The authority's certificate, PEM.
    pub fn ca_pem(&self) -> &str {
        self.authority.ca_pem()
    }

    /// The machine user named `name`: `admin`, `member`, `outsider` or
    /// `operator`.
    pub fn machine(&self, name: &str) -> &Machine {
        self.state
            .machines
            .iter()
            .find(|m| m.name == name)
            .unwrap_or_else(|| panic!("no machine user {name}"))
    }

    /// An access token from a password login of the person named `name` —
    /// `e2e`, `peer`, `collab` or `tenant` — asked with every scope the live
    /// run's login asks.
    pub fn person_token(&self, name: &str) -> String {
        let (i, &(_, org, roles)) = PEOPLE
            .iter()
            .enumerate()
            .find(|(_, p)| p.0 == name)
            .unwrap_or_else(|| panic!("no person {name}"));
        let scopes = [
            "openid".to_string(),
            format!("urn:zitadel:iam:org:project:id:{PROJECT}:aud"),
            "urn:zitadel:iam:org:projects:roles".to_string(),
            "urn:zitadel:iam:user:resourceowner".to_string(),
        ];
        access_token(&self.state, &format!("30000000000000050{i}"), org, roles, &scopes, CLIENT)
    }

    /// Every request it was asked, `METHOD path`, in order.
    pub fn asked(&self) -> Vec<String> {
        self.state.asked.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// An access token for `sub` of `org`, holding `roles` in the project, for
/// `scopes`, asked by `client_id`, as Zitadel shapes one.
fn access_token(st: &State, sub: &str, org: &str, roles: &[&str], scopes: &[String], client_id: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let has = |s: &str| scopes.iter().any(|x| x == s);
    let nonce = {
        let mut b = [0u8; 16];
        SystemRandom::new().fill(&mut b).expect("random");
        URL_SAFE_NO_PAD.encode(b)
    };
    let mut claims = json!({
        "iss": st.issuer, "sub": sub, "iat": now, "nbf": now, "exp": now + LIFETIME_SECS,
        "jti": nonce, "client_id": client_id,
    });
    claims["aud"] = if has(&format!("urn:zitadel:iam:org:project:id:{PROJECT}:aud")) {
        json!([PROJECT, CLIENT])
    } else {
        json!([CLIENT])
    };
    let domain = format!("{org}.standin.example");
    if has("urn:zitadel:iam:org:projects:roles") {
        // The project's own claim alone: the generic one is absent.
        let grants: BTreeMap<&str, Value> = roles.iter().map(|r| (*r, json!({ org: domain }))).collect();
        claims[format!("urn:zitadel:iam:org:project:{PROJECT}:roles")] = json!(grants);
    }
    if has("urn:zitadel:iam:user:resourceowner") {
        claims["urn:zitadel:iam:user:resourceowner:id"] = json!(org);
        claims["urn:zitadel:iam:user:resourceowner:name"] = json!(format!("org {org}"));
        claims["urn:zitadel:iam:user:resourceowner:primary_domain"] = json!(domain);
    }
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(SIGNING_KID.into());
    jsonwebtoken::encode(&header, &claims, &st.signing.encoding()).expect("sign the access token")
}

// ─── The endpoints ──────────────────────────────────────────────────────────

fn serve(mut conn: impl Read + Write, st: &State) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        match conn.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let mut parts = lines.next().unwrap_or("").split(' ');
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    let len: usize = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse().ok())
        .unwrap_or(0);
    while buf.len() < head_end + len {
        match conn.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let body = String::from_utf8_lossy(&buf[head_end..(head_end + len).min(buf.len())]).to_string();
    st.asked.lock().unwrap_or_else(|e| e.into_inner()).push(format!("{method} {path}"));
    let (status, answer) = handle(st, &method, &path, &body);
    let text = answer.to_string();
    let _ = write!(
        conn,
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
    let _ = conn.flush();
}

fn handle(st: &State, method: &str, path: &str, body: &str) -> (u16, Value) {
    let issuer = &st.issuer;
    match (method, path) {
        ("GET", "/.well-known/openid-configuration") => (
            200,
            json!({
                "issuer": issuer,
                "jwks_uri": format!("{issuer}/oauth/v2/keys"),
                "token_endpoint": format!("{issuer}/oauth/v2/token"),
                "introspection_endpoint": format!("{issuer}/oauth/v2/introspect"),
            }),
        ),
        ("GET", "/oauth/v2/keys") => (200, json!({ "keys": [st.signing.jwk(SIGNING_KID)] })),
        ("POST", "/oauth/v2/token") => token(st, body),
        _ => (404, json!({ "error": "not found" })),
    }
}

/// The token endpoint: the jwt-bearer grant of a machine user, whose
/// assertion is signed by its key, names it as `iss` and `sub`, and is for
/// this issuer.
fn token(st: &State, body: &str) -> (u16, Value) {
    let form: BTreeMap<String, String> = body
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), percent_decode(v)))
        .collect();
    if form.get("grant_type").map(String::as_str) != Some("urn:ietf:params:oauth:grant-type:jwt-bearer") {
        return (400, json!({ "error": "unsupported_grant_type" }));
    }
    let assertion = form.get("assertion").cloned().unwrap_or_default();
    let refused = |why: String| (400, json!({ "error": "invalid_grant", "error_description": why }));
    let kid = match jsonwebtoken::decode_header(&assertion) {
        Ok(h) => h.kid.unwrap_or_default(),
        Err(e) => return refused(e.to_string()),
    };
    let Some(m) = st.machines.iter().find(|m| m.key_id == kid) else {
        return refused(format!("no key {kid}"));
    };
    let mut v = Validation::new(Algorithm::RS256);
    v.set_audience(&[st.issuer.as_str()]);
    let claims = match jsonwebtoken::decode::<Value>(&assertion, &m.key.decoding(), &v) {
        Ok(t) => t.claims,
        Err(e) => return refused(e.to_string()),
    };
    if claims["iss"] != json!(m.user_id) || claims["sub"] != json!(m.user_id) {
        return refused("the assertion does not name its key's user".into());
    }
    let scopes: Vec<String> = form.get("scope").map(|s| s.split(' ').map(str::to_string).collect()).unwrap_or_default();
    let token = access_token(st, &m.user_id, m.org, m.roles, &scopes, &m.user_id);
    (200, json!({ "access_token": token, "token_type": "Bearer", "expires_in": LIFETIME_SECS }))
}

fn percent_decode(v: &str) -> String {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                match std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    Some(x) => {
                        out.push(x);
                        i += 3;
                    }
                    None => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}
