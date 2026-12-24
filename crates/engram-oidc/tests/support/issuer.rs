//! An OpenID Connect provider stand-in, in process, over plain HTTP on
//! loopback: a discovery document, a key set that can be rotated, and an
//! introspection endpoint — with switches to take the provider down, to
//! make it unreachable or slow, to let one held request through, to answer a
//! token inactive, and to count how often the key set was fetched and how
//! often anything was asked at all. It signs tokens with real ES256 keys.
//!
//! [`MockIssuer::start_over`] serves it over https instead: each accepted
//! socket is handed to the test's wrapper, which completes a TLS handshake
//! under a certificate of the test's making, so this file needs no TLS of
//! its own.
//!
//! Test code only; the server's tests include the same file by path.

#![allow(dead_code, clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};

struct Key {
    kid: String,
    pair: rcgen::KeyPair,
}

struct State {
    keys: Vec<Key>,
    down: bool,
    jwks_fetches: u64,
    discovery_fetches: u64,
    inactive: Vec<String>,
    introspection_down: bool,
    discovery_issuer: Option<String>,
    blackholed: bool,
    requests: u64,
    held: u64,
    /// Held requests let through, by the order they were held in.
    released: std::collections::BTreeSet<u64>,
    /// How long every answer takes.
    delay: Duration,
    /// Connections whose wrapper refused them: an https client that did not
    /// complete its handshake.
    handshakes_failed: u64,
}

/// A connection the stand-in answers on: the socket itself, or what a
/// test's wrapper made of it.
pub trait Conn: Read + Write + Send {}

impl<T: Read + Write + Send> Conn for T {}

/// What a test makes of each accepted socket before it is answered on — a
/// TLS session, its handshake completed — or why it could not.
pub type Wrap = Arc<dyn Fn(TcpStream) -> std::io::Result<Box<dyn Conn>> + Send + Sync>;

/// A running stand-in provider.
#[derive(Clone)]
pub struct MockIssuer {
    addr: SocketAddr,
    state: Arc<Mutex<State>>,
    /// Whether it is served over https, through a test's wrapper.
    https: bool,
}

impl MockIssuer {
    /// Start one, with one signing key, over plain HTTP.
    pub fn start() -> MockIssuer {
        MockIssuer::started(None)
    }

    /// Start one over https: every accepted socket is answered on what
    /// `wrap` makes of it, and one it refuses is counted
    /// ([`MockIssuer::handshakes_failed`]) and closed unanswered.
    pub fn start_over(wrap: Wrap) -> MockIssuer {
        MockIssuer::started(Some(wrap))
    }

    fn started(wrap: Option<Wrap>) -> MockIssuer {
        let state = Arc::new(Mutex::new(State {
            keys: vec![Key {
                kid: "k1".into(),
                pair: rcgen::KeyPair::generate().expect("key"),
            }],
            down: false,
            jwks_fetches: 0,
            discovery_fetches: 0,
            inactive: Vec::new(),
            introspection_down: false,
            discovery_issuer: None,
            blackholed: false,
            requests: 0,
            held: 0,
            released: std::collections::BTreeSet::new(),
            delay: Duration::ZERO,
            handshakes_failed: 0,
        }));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let me = MockIssuer {
            addr,
            state: Arc::clone(&state),
            https: wrap.is_some(),
        };
        let issuer = me.issuer();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(conn) = conn else { continue };
                let st = Arc::clone(&state);
                let issuer = issuer.clone();
                let wrap = wrap.clone();
                std::thread::spawn(move || {
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(10)));
                    let conn: Box<dyn Conn> = match wrap {
                        None => Box::new(conn),
                        Some(wrap) => match wrap(conn) {
                            Ok(c) => c,
                            Err(_) => {
                                st.lock().unwrap_or_else(|e| e.into_inner()).handshakes_failed += 1;
                                return;
                            }
                        },
                    };
                    serve(conn, &st, &issuer);
                });
            }
        });
        me
    }

    /// The issuer URL, which is also `iss`: `http://127.0.0.1:<port>`, or
    /// `https://…` when it was started over https.
    pub fn issuer(&self) -> String {
        let scheme = if self.https { "https" } else { "http" };
        format!("{scheme}://{}", self.addr)
    }

    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.state.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// A token with `claims`, signed ES256 by the newest key.
    pub fn token(&self, claims: &Value) -> String {
        self.with(|s| {
            let k = s.keys.last().expect("a key");
            let mut h = Header::new(Algorithm::ES256);
            h.kid = Some(k.kid.clone());
            jsonwebtoken::encode(
                &h,
                claims,
                &EncodingKey::from_ec_pem(k.pair.serialize_pem().as_bytes()).expect("ec key"),
            )
            .expect("sign")
        })
    }

    /// A token under a header of the caller's making, signed by the newest
    /// key — or, for HS256, with `secret`.
    pub fn token_with(&self, header: Header, claims: &Value, secret: Option<&[u8]>) -> String {
        self.with(|s| {
            let key = match secret {
                Some(sec) => EncodingKey::from_secret(sec),
                None => EncodingKey::from_ec_pem(s.keys.last().expect("key").pair.serialize_pem().as_bytes())
                    .expect("ec key"),
            };
            jsonwebtoken::encode(&header, claims, &key).expect("sign")
        })
    }

    /// The newest key's public point, as bytes — what an attacker might use as
    /// an HMAC secret.
    pub fn public_key(&self) -> Vec<u8> {
        self.with(|s| s.keys.last().expect("key").pair.public_key_raw().to_vec())
    }

    /// Add a new signing key and use it from now on.
    pub fn rotate(&self) -> String {
        self.with(|s| {
            let kid = format!("k{}", s.keys.len() + 1);
            s.keys.push(Key {
                kid: kid.clone(),
                pair: rcgen::KeyPair::generate().expect("key"),
            });
            kid
        })
    }

    /// Answer every request `503`.
    pub fn set_down(&self, down: bool) {
        self.with(|s| s.down = down);
    }

    /// Take every request and answer none, as a provider behind a dropped
    /// route does, until this is turned off again (or a minute has passed):
    /// then each held request is answered as usual.
    pub fn set_blackholed(&self, on: bool) {
        self.with(|s| s.blackholed = on);
    }

    /// Let the `n`th request held while blackholed (from 1) through, to be
    /// answered as usual, and keep holding the rest.
    pub fn release(&self, n: u64) {
        self.with(|s| s.released.insert(n));
    }

    /// Take `delay` over every answer, as a provider that is slow but still
    /// answers does.
    pub fn set_delay(&self, delay: Duration) {
        self.with(|s| s.delay = delay);
    }

    /// How many requests reached it, answered or not.
    pub fn requests(&self) -> u64 {
        self.with(|s| s.requests)
    }

    /// How many connections its https wrapper refused: clients that did not
    /// complete a handshake with it.
    pub fn handshakes_failed(&self) -> u64 {
        self.with(|s| s.handshakes_failed)
    }

    /// How many requests it has held unanswered while blackholed.
    pub fn held(&self) -> u64 {
        self.with(|s| s.held)
    }

    /// How often the key set was fetched.
    pub fn jwks_fetches(&self) -> u64 {
        self.with(|s| s.jwks_fetches)
    }

    /// How often discovery was fetched.
    pub fn discovery_fetches(&self) -> u64 {
        self.with(|s| s.discovery_fetches)
    }

    /// Introspection answers `token` inactive.
    pub fn deactivate(&self, token: &str) {
        self.with(|s| s.inactive.push(token.to_string()));
    }

    /// Introspection answers `503`.
    pub fn set_introspection_down(&self, down: bool) {
        self.with(|s| s.introspection_down = down);
    }

    /// Discovery names another issuer.
    pub fn lie_in_discovery(&self, issuer: &str) {
        self.with(|s| s.discovery_issuer = Some(issuer.to_string()));
    }
}

fn serve(mut conn: Box<dyn Conn>, state: &Mutex<State>, issuer: &str) {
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
    let (held, delay) = {
        let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
        s.requests += 1;
        let held = s.blackholed.then(|| {
            s.held += 1;
            s.held
        });
        (held, s.delay)
    };
    if let Some(n) = held {
        let until = std::time::Instant::now() + Duration::from_secs(60);
        let holding = || {
            let s = state.lock().unwrap_or_else(|e| e.into_inner());
            s.blackholed && !s.released.contains(&n)
        };
        while holding() && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    std::thread::sleep(delay);
    let (status, answer) = {
        let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
        handle(&mut s, &method, &path, &body, issuer)
    };
    let text = answer.to_string();
    let _ = write!(
        conn,
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
    // A TLS session holds what was written until it is flushed.
    let _ = conn.flush();
}

fn handle(s: &mut State, method: &str, path: &str, body: &str, issuer: &str) -> (u16, Value) {
    if s.down {
        return (503, json!({ "error": "down" }));
    }
    match (method, path) {
        ("GET", "/.well-known/openid-configuration") => {
            s.discovery_fetches += 1;
            (
                200,
                json!({
                    "issuer": s.discovery_issuer.clone().unwrap_or_else(|| issuer.to_string()),
                    "jwks_uri": format!("{issuer}/keys"),
                    "introspection_endpoint": format!("{issuer}/introspect"),
                }),
            )
        }
        ("GET", "/keys") => {
            s.jwks_fetches += 1;
            let keys: Vec<Value> = s
                .keys
                .iter()
                .map(|k| {
                    let raw = k.pair.public_key_raw();
                    json!({
                        "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": k.kid,
                        "x": B64URL.encode(&raw[1..33]), "y": B64URL.encode(&raw[33..65]),
                    })
                })
                .collect();
            (200, json!({ "keys": keys }))
        }
        ("POST", "/introspect") => {
            if s.introspection_down {
                return (503, json!({ "error": "down" }));
            }
            let form: BTreeMap<String, String> = body
                .split('&')
                .filter_map(|kv| kv.split_once('='))
                .map(|(k, v)| (k.to_string(), percent_decode(v)))
                .collect();
            let token = form.get("token").cloned().unwrap_or_default();
            (200, json!({ "active": !s.inactive.contains(&token) }))
        }
        _ => (404, json!({ "error": "not found" })),
    }
}

fn percent_decode(v: &str) -> String {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let h = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok());
                match h {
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
