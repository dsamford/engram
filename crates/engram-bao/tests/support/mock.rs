//! An OpenBao stand-in, in process, over plain HTTP on loopback — the subset
//! this server speaks: AppRole and Kubernetes login, token lookup and renewal,
//! Transit (keys, encrypt, decrypt, rotate, config, delete), KV version 2
//! reads, and PKI signing. Real authenticated encryption behind Transit, a
//! real CA behind PKI, real token expiry.
//!
//! The switches are what the tests are about: take the whole server `down`
//! (every request answered `503`, the sealed shape), `deny` one Transit key
//! (a customer revoking this server's access: `403` on its paths), mount an
//! engine or a login method somewhere other than its default path, answer
//! slowly, and inspect what was asked for, and in which namespace. A login's
//! token can be held to a policy written as OpenBao reads one (`grant_only`,
//! `policy`), every request it does not grant refused and recorded; an
//! AppRole secret id can be used up by one login, a token's life capped
//! however it is renewed, and the server made to stop answering part way
//! through a run.
//!
//! [`MockBao::start_over`] serves it over https instead: each accepted
//! socket is handed to the test's wrapper, which completes a TLS handshake
//! under a certificate of the test's making, so this file needs no TLS of
//! its own.
//!
//! Test code only. `engram-bao`'s tests include it as a module, and the
//! server's tests include the same file by path.

#![allow(dead_code, clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use engram_crypto::{Dek, KeyEpoch, KeyId, Secret, Sealer, StreamId, SystemKeyRng};
use engram_key::Realm;
use serde_json::{Value, json};

struct TransitKey {
    versions: Vec<Arc<Dek>>,
    deletion_allowed: bool,
}

struct State {
    down: bool,
    token_ttl: Duration,
    tokens: BTreeMap<String, Instant>,
    static_tokens: BTreeSet<String>,
    approle: BTreeMap<String, String>,
    kubernetes: BTreeMap<String, String>,
    transit: BTreeMap<String, TransitKey>,
    denied: BTreeSet<String>,
    kv: BTreeMap<String, BTreeMap<String, String>>,
    /// Each KV secret's version, one more at every write: what a
    /// check-and-set write names. A secret deleted keeps it.
    kv_versions: BTreeMap<String, u64>,
    /// The paths whose next request is made and its answer never sent: the
    /// connection is closed instead, as a timeout or a reset leaves it.
    drop_answer: BTreeSet<String>,
    log: Vec<String>,
    /// Each request as `log` has it, with the namespace it named.
    namespaced: Vec<(String, Option<String>)>,
    /// The mounts each engine and login method answers at.
    transit_mounts: BTreeSet<String>,
    pki_mounts: BTreeSet<String>,
    kv_mounts: BTreeSet<String>,
    /// Whether a read of a deleted secret answers `404` without the deleted
    /// version's metadata, as an OpenBao whose answer carries none does: the
    /// client then reads the secret's metadata for its version.
    deleted_without_metadata: bool,
    auth_mounts: BTreeMap<String, &'static str>,
    /// How long every answer waits before it is sent.
    delay: Duration,
    next: u64,
    private_keys_returned: u64,
    ca: rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
    /// Connections whose wrapper refused them: an https client that did not
    /// complete its handshake.
    handshakes_failed: u64,
    /// The policy every token a login issued is held to, when one is set
    /// ([`MockBao::grant_only`]): `None` grants everything.
    grants: Option<Vec<Grant>>,
    /// Each request a policy refused, as `METHOD path`.
    refused_by_policy: Vec<String>,
    /// AppRole roles whose secret id is used up by its first login.
    single_use: BTreeSet<String>,
    /// Logins refused, as `METHOD path`.
    logins_refused: Vec<String>,
    /// The longest a token a login issued lives, renewals and all.
    token_max_ttl: Option<Duration>,
    /// When each token a login issued was issued.
    issued: BTreeMap<String, Instant>,
    /// Requests whose `METHOD path` starts with this answered `503` from
    /// the `n`-th on, and how many have been seen.
    unavailable_from: Option<(String, u64)>,
    unavailable_seen: u64,
    /// Whether a connection is kept open for the client's next request, as
    /// OpenBao keeps one ([`MockBao::keep_alive`]): otherwise every answer
    /// closes its connection.
    keep_alive: bool,
}

/// One stanza of an OpenBao policy, as the stand-in holds a token to it
/// ([`MockBao::grant_only`], [`policy`]): a path — exact, `+` for one
/// segment, or ending in `*` for any rest — its capabilities, and the
/// parameters a request to it may carry, when the stanza names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The path, after `/v1/`.
    pub path: String,
    /// `create`, `read`, `update`, `delete`, `list`, or `deny`.
    pub capabilities: Vec<String>,
    /// `allowed_parameters`: each parameter a request may carry, with the
    /// values it may take — none listed, any. `None`: any parameter.
    pub allowed_parameters: Option<BTreeMap<String, Vec<String>>>,
}

/// The stanzas of the policies `hcl` holds, in the HCL OpenBao reads, as far
/// as these tests write it: `path "…" { capabilities = […]
/// allowed_parameters = { "k" = […], … } }`, with `#` comments. Anything else
/// panics, naming it: a policy read wrongly would test nothing.
pub fn policy(hcl: &str) -> Vec<Grant> {
    let mut tokens = Vec::new();
    let mut chars = hcl.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '#' => {
                for c in chars.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
            }
            '"' => {
                let mut s = String::new();
                for c in chars.by_ref() {
                    if c == '"' {
                        break;
                    }
                    s.push(c);
                }
                tokens.push(format!("\"{s}"));
            }
            '{' | '}' | '[' | ']' | '=' | ',' => tokens.push(c.to_string()),
            c if c.is_whitespace() => {}
            c => {
                let mut word = c.to_string();
                while let Some(n) = chars.peek().copied().filter(|n| n.is_alphanumeric() || *n == '_') {
                    word.push(n);
                    chars.next();
                }
                tokens.push(word);
            }
        }
    }
    let tokens = std::cell::RefCell::new(tokens.into_iter());
    let next = || tokens.borrow_mut().next().unwrap_or_else(|| panic!("the policy ends early: {hcl}"));
    let string = |t: String| t.strip_prefix('"').map(str::to_string).unwrap_or_else(|| panic!("{t:?} is not a string"));
    let mut grants = Vec::new();
    while tokens.borrow().len() > 0 {
        assert_eq!(next(), "path", "a policy holds path stanzas alone");
        let path = string(next());
        assert_eq!(next(), "{");
        let mut grant = Grant { path, capabilities: Vec::new(), allowed_parameters: None };
        loop {
            let key = next();
            match key.as_str() {
                "}" => break,
                "," => continue,
                "capabilities" => {
                    assert_eq!(next(), "=");
                    assert_eq!(next(), "[");
                    loop {
                        match next().as_str() {
                            "]" => break,
                            "," => {}
                            t => grant.capabilities.push(string(t.to_string())),
                        }
                    }
                }
                "allowed_parameters" => {
                    assert_eq!(next(), "=");
                    assert_eq!(next(), "{");
                    let mut allowed = BTreeMap::new();
                    loop {
                        let name = match next().as_str() {
                            "}" => break,
                            "," => continue,
                            t => string(t.to_string()),
                        };
                        assert_eq!(next(), "=");
                        assert_eq!(next(), "[");
                        let mut values = Vec::new();
                        loop {
                            match next().as_str() {
                                "]" => break,
                                "," => {}
                                t => values.push(string(t.to_string())),
                            }
                        }
                        allowed.insert(name, values);
                    }
                    grant.allowed_parameters = Some(allowed);
                }
                other => panic!("a stanza of the policy holds {other:?}, which these tests do not read: {hcl}"),
            }
        }
        grants.push(grant);
    }
    grants
}

/// Whether `pattern`, a policy's path, names `path`: segment by segment, `+`
/// any one segment, and a pattern ending in `*` any rest from there.
fn path_matches(pattern: &str, path: &str) -> bool {
    let glob = pattern.ends_with('*');
    let pattern: Vec<&str> = pattern.trim_end_matches('*').split('/').collect();
    let path: Vec<&str> = path.split('/').collect();
    for (i, want) in pattern.iter().enumerate() {
        let Some(have) = path.get(i) else {
            return false;
        };
        let last = i == pattern.len() - 1;
        let fits = if last && glob { *want == "+" || have.starts_with(want) } else { *want == "+" || want == have };
        if !fits {
            return false;
        }
    }
    glob || path.len() == pattern.len()
}

/// Where policy pattern `pattern` ranks among the patterns that name one
/// path, highest last, as OpenBao ranks them: an exact path above every
/// pattern; then the one whose first `+` or `*` comes later; one not ending
/// in `*` above one that does; fewer `+` segments; the longer; and the
/// lexicographically smaller.
fn rank(pattern: &str) -> (bool, usize, bool, std::cmp::Reverse<usize>, usize, std::cmp::Reverse<&str>) {
    let stem = pattern.strip_suffix('*');
    let glob = stem.is_some();
    let stem = stem.unwrap_or(pattern);
    let plus = stem.split('/').filter(|s| *s == "+").count();
    let first = pattern.find('+').unwrap_or(stem.len());
    (!glob && plus == 0, first, !glob, std::cmp::Reverse(plus), stem.len(), std::cmp::Reverse(stem))
}

/// Whether `grants` let a request of `capability` to `path` with `body`
/// through, as OpenBao lets one through across the policies a token holds.
/// One rule applies to a path: the stanzas of the highest-ranked pattern
/// that names it ([`rank`]) — its exact path, when a stanza gives it — and
/// no other's, a `deny` among those of a lower rank included. The stanzas of
/// that one pattern, from every policy, are joined: a `deny` among them
/// refuses the path; otherwise one must grant the capability, and every
/// parameter the body carries must be allowed by their `allowed_parameters`
/// joined, a parameter's values added together and any value allowed where
/// one of them allows any.
fn permitted(grants: &[Grant], capability: &str, path: &str, body: &Value) -> bool {
    let naming: Vec<&Grant> = grants.iter().filter(|g| path_matches(&g.path, path)).collect();
    let Some(rule) = naming.iter().map(|g| g.path.as_str()).max_by_key(|p| rank(p)) else {
        return false;
    };
    let joined: Vec<&Grant> = naming.iter().copied().filter(|g| g.path == rule).collect();
    let capabilities: BTreeSet<&str> = joined.iter().flat_map(|g| g.capabilities.iter().map(String::as_str)).collect();
    if capabilities.contains("deny") || !capabilities.contains(capability) {
        return false;
    }
    let mut allowed: Option<BTreeMap<String, Vec<String>>> = None;
    for a in joined.iter().filter_map(|g| g.allowed_parameters.as_ref()) {
        let into = allowed.get_or_insert_with(BTreeMap::new);
        for (k, values) in a {
            match into.get_mut(k) {
                None => {
                    into.insert(k.clone(), values.clone());
                }
                Some(have) if have.is_empty() || values.is_empty() => have.clear(),
                Some(have) => have.extend(values.iter().cloned()),
            }
        }
    }
    allowed.is_none_or(|allowed| {
        body.as_object().is_none_or(|o| {
            o.iter().all(|(k, v)| {
                let value = v.as_str().map_or_else(|| v.to_string(), str::to_string);
                allowed.contains_key("*") || allowed.get(k).is_some_and(|values| values.is_empty() || values.contains(&value))
            })
        })
    })
}

/// A connection the stand-in answers on: the socket itself, or what a
/// test's wrapper made of it.
pub trait Conn: Read + Write + Send {}

impl<T: Read + Write + Send> Conn for T {}

/// What a test makes of each accepted socket before it is answered on — a
/// TLS session, its handshake completed — or why it could not.
pub type Wrap = Arc<dyn Fn(TcpStream) -> std::io::Result<Box<dyn Conn>> + Send + Sync>;

/// A running stand-in.
#[derive(Clone)]
pub struct MockBao {
    addr: SocketAddr,
    state: Arc<Mutex<State>>,
    /// Whether it is served over https, through a test's wrapper.
    https: bool,
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    engram_crypto::KeyRng::fill(&SystemKeyRng::new(), &mut b).expect("random");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl MockBao {
    /// Start one, with a root token `root` and tokens issued by login living
    /// `token_ttl`.
    pub fn start(token_ttl: Duration) -> MockBao {
        MockBao::started(token_ttl, None)
    }

    /// [`MockBao::start`], over https: every accepted socket is answered on
    /// what `wrap` makes of it, and one it refuses is counted
    /// ([`MockBao::handshakes_failed`]) and closed unanswered.
    pub fn start_over(token_ttl: Duration, wrap: Wrap) -> MockBao {
        MockBao::started(token_ttl, Some(wrap))
    }

    fn started(token_ttl: Duration, wrap: Option<Wrap>) -> MockBao {
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        p.distinguished_name.push(rcgen::DnType::CommonName, "mock bao pki");
        let ca = rcgen::CertifiedIssuer::self_signed(p, rcgen::KeyPair::generate().expect("key"))
            .expect("ca");
        let state = Arc::new(Mutex::new(State {
            down: false,
            token_ttl,
            tokens: BTreeMap::new(),
            static_tokens: ["root".to_string()].into_iter().collect(),
            approle: BTreeMap::new(),
            kubernetes: BTreeMap::new(),
            transit: BTreeMap::new(),
            denied: BTreeSet::new(),
            kv: BTreeMap::new(),
            kv_versions: BTreeMap::new(),
            drop_answer: BTreeSet::new(),
            log: Vec::new(),
            namespaced: Vec::new(),
            transit_mounts: ["transit".to_string()].into_iter().collect(),
            pki_mounts: ["pki".to_string()].into_iter().collect(),
            kv_mounts: ["secret".to_string()].into_iter().collect(),
            deleted_without_metadata: false,
            auth_mounts: [("approle".to_string(), "approle"), ("kubernetes".to_string(), "kubernetes")]
                .into_iter()
                .collect(),
            delay: Duration::ZERO,
            next: 0,
            private_keys_returned: 0,
            ca,
            handshakes_failed: 0,
            grants: None,
            refused_by_policy: Vec::new(),
            single_use: BTreeSet::new(),
            logins_refused: Vec::new(),
            token_max_ttl: None,
            issued: BTreeMap::new(),
            unavailable_from: None,
            unavailable_seen: 0,
            keep_alive: false,
        }));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let st = Arc::clone(&state);
        let https = wrap.is_some();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(conn) = conn else { continue };
                // Each segment goes out as it is written, as OpenBao's own
                // server (Go's net/http) sends it: with Nagle's delay on, a
                // reply in pieces waited each time for the client's delayed
                // ACK, about 40 ms a call (ledger L-2106).
                let _ = conn.set_nodelay(true);
                let st = Arc::clone(&st);
                let wrap = wrap.clone();
                std::thread::spawn(move || {
                    // A connection kept for the client's next request waits
                    // as long as its client keeps it idle between calls.
                    let kept = st.lock().unwrap_or_else(|e| e.into_inner()).keep_alive;
                    let idle = if kept { 300 } else { 10 };
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(idle)));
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
                    serve(conn, &st);
                });
            }
        });
        MockBao { addr, state, https }
    }

    /// `http://127.0.0.1:<port>`, or `https://…` when it was started over
    /// https.
    pub fn address(&self) -> String {
        let scheme = if self.https { "https" } else { "http" };
        format!("{scheme}://{}", self.addr)
    }

    /// How many connections its https wrapper refused: clients that did not
    /// complete a handshake with it.
    pub fn handshakes_failed(&self) -> u64 {
        self.with(|s| s.handshakes_failed)
    }

    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.state.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Answer every request `503`, as a sealed or unreachable server does.
    pub fn set_down(&self, down: bool) {
        self.with(|s| s.down = down);
    }

    /// Refuse (`403`) every request that names Transit key `key` — a
    /// customer revoking this server's access — or restore it.
    pub fn deny_key(&self, key: &str, denied: bool) {
        self.with(|s| {
            if denied {
                s.denied.insert(key.to_string());
            } else {
                s.denied.remove(key);
            }
        });
    }

    /// Accept AppRole `role_id` with `secret_id`.
    pub fn add_approle(&self, role_id: &str, secret_id: &str) {
        self.with(|s| s.approle.insert(role_id.into(), secret_id.into()));
    }

    /// Accept Kubernetes role `role` for service-account token `jwt`.
    pub fn add_kubernetes(&self, role: &str, jwt: &str) {
        self.with(|s| s.kubernetes.insert(role.into(), jwt.into()));
    }

    /// Put `fields` at KV version 2 path `secret/data/<path>`, as another
    /// writer would: a new version of the secret.
    pub fn put_kv(&self, path: &str, fields: &[(&str, &str)]) {
        self.with(|s| {
            let at = format!("secret/data/{path}");
            s.kv.insert(at.clone(), fields.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect());
            *s.kv_versions.entry(at).or_insert(0) += 1;
        });
    }

    /// The fields at KV version 2 path `secret/data/<path>`, if any.
    pub fn kv(&self, path: &str) -> Option<BTreeMap<String, String>> {
        self.with(|s| s.kv.get(&format!("secret/data/{path}")).cloned())
    }

    /// Put back KV version 2 path `secret/data/<path>` as it was: `fields`
    /// at `version`, or nothing — a restore of OpenBao's own storage, which
    /// is outside every host this server runs on.
    pub fn set_kv(&self, path: &str, fields: Option<BTreeMap<String, String>>, version: u64) {
        self.with(|s| {
            let at = format!("secret/data/{path}");
            match fields {
                Some(f) => {
                    s.kv.insert(at.clone(), f);
                    s.kv_versions.insert(at, version);
                }
                None => {
                    s.kv.remove(&at);
                    s.kv_versions.remove(&at);
                }
            }
        });
    }

    /// Delete KV version 2 path `secret/data/<path>` as `bao kv delete`
    /// does — the default delete, which keeps the count of the secret's
    /// versions: its fields are gone, a read answers `404` with the deleted
    /// version's metadata, and a check-and-set write names that version.
    pub fn delete_kv(&self, path: &str) {
        self.with(|s| s.kv.remove(&format!("secret/data/{path}")));
    }

    /// Make the next request to `path` (after `/v1/`), and close its
    /// connection without its answer: a timeout or a reset after OpenBao
    /// made the change.
    pub fn drop_next_answer(&self, path: &str) {
        self.with(|s| s.drop_answer.insert(path.to_string()));
    }

    /// Create Transit key `name` — a customer's own key, made on their side.
    pub fn create_key(&self, name: &str) {
        self.with(|s| {
            s.transit.entry(name.into()).or_insert_with(|| TransitKey {
                versions: vec![new_dek()],
                deletion_allowed: false,
            });
        });
    }

    /// Delete Transit key `name` and every version of it, as `bao delete
    /// transit/keys/<name>` does once its deletion is allowed: what the owner
    /// does to shred the copies of a key table it wrapped.
    pub fn delete_key(&self, name: &str) {
        self.with(|s| s.transit.remove(name));
    }

    /// Whether Transit key `name` exists.
    pub fn has_key(&self, name: &str) -> bool {
        self.with(|s| s.transit.contains_key(name))
    }

    /// Every request, as `METHOD path`.
    pub fn log(&self) -> Vec<String> {
        self.with(|s| s.log.clone())
    }

    /// Every request, as `METHOD path`, with the namespace it named
    /// (`X-Vault-Namespace`).
    pub fn namespaced_log(&self) -> Vec<(String, Option<String>)> {
        self.with(|s| s.namespaced.clone())
    }

    /// Serve Transit at `mount` too, beside `transit`.
    pub fn mount_transit(&self, mount: &str) {
        self.with(|s| s.transit_mounts.insert(mount.into()));
    }

    /// Serve PKI at `mount` too, beside `pki`.
    pub fn mount_pki(&self, mount: &str) {
        self.with(|s| s.pki_mounts.insert(mount.into()));
    }

    /// Serve KV version 2 at `mount` too, beside `secret`.
    pub fn mount_kv(&self, mount: &str) {
        self.with(|s| s.kv_mounts.insert(mount.into()));
    }

    /// The fields at KV version 2 path `<mount>/data/<path>`, if any.
    pub fn kv_at(&self, mount: &str, path: &str) -> Option<BTreeMap<String, String>> {
        self.with(|s| s.kv.get(&format!("{mount}/data/{path}")).cloned())
    }

    /// [`MockBao::delete_kv`] at `mount`.
    pub fn delete_kv_at(&self, mount: &str, path: &str) {
        self.with(|s| s.kv.remove(&format!("{mount}/data/{path}")));
    }

    /// Answer a read of a deleted secret with `404` and no metadata, or with
    /// the deleted version's metadata as KV version 2 does.
    pub fn answer_deleted_without_metadata(&self, without: bool) {
        self.with(|s| s.deleted_without_metadata = without);
    }

    /// Log in by `method` (`approle` or `kubernetes`) at `mount` too, beside
    /// the method's own name.
    pub fn mount_auth(&self, mount: &str, method: &'static str) {
        self.with(|s| s.auth_mounts.insert(mount.into(), method));
    }

    /// Hold every answer `delay` before it is sent: a slow server.
    pub fn set_delay(&self, delay: Duration) {
        self.with(|s| s.delay = delay);
    }

    /// How many answers carried a private key (`pki/issue`).
    pub fn private_keys_returned(&self) -> u64 {
        self.with(|s| s.private_keys_returned)
    }

    /// Expire every token issued by a login.
    pub fn expire_tokens(&self) {
        self.with(|s| s.tokens.clear());
    }

    /// The PKI authority, as PEM.
    pub fn ca_pem(&self) -> String {
        self.with(|s| s.ca.pem())
    }

    /// Hold every token a login issues to `grants` — the stanzas of the
    /// policies its role carries, with no default policy — as OpenBao holds
    /// one: a request a stanza does not grant is answered `403`, `permission
    /// denied`, and recorded ([`MockBao::refused_by_policy`]). A write is a
    /// `create` where the thing written is not there — a KV secret never
    /// written, a Transit key an encrypt would make — and an `update`
    /// otherwise, as OpenBao asks of a path that tells the two apart; a
    /// Transit key's own path tells them apart for no one, so a write to it is
    /// an `update`. A login is no request a policy holds. A static token —
    /// `root` — is held to nothing. Replaces any policy set before.
    pub fn grant_only(&self, grants: Vec<Grant>) {
        self.with(|s| s.grants = Some(grants));
    }

    /// Every request a policy set by [`MockBao::grant_only`] refused, as
    /// `METHOD path`.
    pub fn refused_by_policy(&self) -> Vec<String> {
        self.with(|s| s.refused_by_policy.clone())
    }

    /// Accept AppRole `role_id` with `secret_id` for one login: the secret
    /// id is used up by it, as one minted with `secret_id_num_uses = 1` is.
    pub fn add_approle_single_use(&self, role_id: &str, secret_id: &str) {
        self.with(|s| {
            s.approle.insert(role_id.into(), secret_id.into());
            s.single_use.insert(role_id.into());
        });
    }

    /// Every login refused, as `METHOD path`.
    pub fn logins_refused(&self) -> Vec<String> {
        self.with(|s| s.logins_refused.clone())
    }

    /// Let no token a login issues live past `max` from its login, however
    /// it is renewed: `token_max_ttl`.
    pub fn set_token_max_ttl(&self, max: Option<Duration>) {
        self.with(|s| s.token_max_ttl = max);
    }

    /// Answer `503`, as a server gone does, to the `nth` request (from 1)
    /// whose `METHOD path` starts with `prefix`, and to every request after
    /// it: OpenBao stopping part way through a run.
    pub fn answer_unavailable_from(&self, prefix: &str, nth: u64) {
        self.with(|s| {
            s.unavailable_from = Some((prefix.to_string(), nth));
            s.unavailable_seen = 0;
        });
    }

    /// Keep each connection open for the client's next request, as OpenBao
    /// does, rather than closing it at every answer: a run of tens of
    /// thousands of calls then reuses the client's pooled connection instead
    /// of opening a loopback connection a call. A request that says
    /// `Connection: close` is answered and its connection closed.
    pub fn keep_alive(&self, on: bool) {
        self.with(|s| s.keep_alive = on);
    }

    /// The names of the Transit keys there are.
    pub fn keys(&self) -> Vec<String> {
        self.with(|s| s.transit.keys().cloned().collect())
    }

    /// The version of the KV version 2 secret at `<mount>/data/<path>`, as a
    /// check-and-set write names it next: 0 for one never written.
    pub fn kv_version_at(&self, mount: &str, path: &str) -> u64 {
        self.with(|s| s.kv_versions.get(&format!("{mount}/data/{path}")).copied().unwrap_or(0))
    }
}

fn new_dek() -> Arc<Dek> {
    Arc::new(
        Dek::generate(
            KeyId::new(Realm(0), KeyEpoch(1)),
            &SystemKeyRng::new(),
        )
        .expect("key"),
    )
}

/// Answer the requests one connection carries: one, or — the connection kept
/// alive ([`MockBao::keep_alive`]) — each in turn until the client closes it.
fn serve(mut conn: Box<dyn Conn>, state: &Mutex<State>) {
    let mut buf = Vec::new();
    while answer_one(&mut conn, state, &mut buf) {}
}

/// Read one request from `conn`, `buf` holding what was read of it already,
/// and answer it: whether the connection is kept for another.
fn answer_one(conn: &mut Box<dyn Conn>, state: &Mutex<State>, buf: &mut Vec<u8>) -> bool {
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        match conn.read(&mut chunk) {
            Ok(0) | Err(_) => return false,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut headers = BTreeMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let len: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    while buf.len() < head_end + len {
        match conn.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let end = (head_end + len).min(buf.len());
    let body: Value = serde_json::from_slice(&buf[head_end..end]).unwrap_or(Value::Null);
    buf.drain(..end);
    let path = target.trim_start_matches("/v1/").split('?').next().unwrap_or("").to_string();
    let (delay, kept) = {
        let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
        s.log.push(format!("{method} {path}"));
        s.namespaced.push((format!("{method} {path}"), headers.get("x-vault-namespace").cloned()));
        (s.delay, s.keep_alive)
    };
    let kept = kept && !headers.get("connection").is_some_and(|c| c.eq_ignore_ascii_case("close"));
    std::thread::sleep(delay);
    let (status, answer, dropped) = {
        let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
        let (status, answer) = handle(&mut s, &method, &path, headers.get("x-vault-token").map(String::as_str), &body);
        (status, answer, s.drop_answer.remove(&path))
    };
    if dropped {
        // Made, and never answered.
        return false;
    }
    let text = if answer.is_null() { String::new() } else { answer.to_string() };
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Service Unavailable",
    };
    let connection = if kept { "keep-alive" } else { "close" };
    // The whole reply in one write (ledger L-2106): `write!` on the
    // connection wrote each piece of the format as a segment of its own.
    let reply = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {connection}\r\n\r\n{text}",
        text.len()
    );
    let sent = conn.write_all(reply.as_bytes()).and_then(|()| conn.flush());
    kept && sent.is_ok()
}

fn errors(status: u16, msg: &str) -> (u16, Value) {
    (status, json!({ "errors": [msg] }))
}

fn login(s: &mut State) -> (u16, Value) {
    let token = format!("s.{}", random_hex(12));
    let now = Instant::now();
    let ttl = s.token_max_ttl.map_or(s.token_ttl, |max| s.token_ttl.min(max));
    s.tokens.insert(token.clone(), now + ttl);
    s.issued.insert(token.clone(), now);
    (
        200,
        json!({ "auth": { "client_token": token, "lease_duration": ttl.as_secs(), "renewable": true } }),
    )
}

/// The capability a request of `method` to `path` asks of a policy, as
/// OpenBao asks it: a write is a `create` of what is not there and an
/// `update` of what is, where the path tells the two apart — a KV version 2
/// secret, a Transit encrypt, which makes its key — and an `update`
/// elsewhere.
fn capability(s: &State, method: &str, path: &str) -> &'static str {
    match method {
        "GET" => "read",
        "DELETE" => "delete",
        "LIST" => "list",
        _ => {
            let kv = s.kv_mounts.iter().any(|m| path.strip_prefix(m.as_str()).is_some_and(|r| r.starts_with("/data/")));
            if kv {
                return if s.kv_versions.contains_key(path) { "update" } else { "create" };
            }
            let (mount, rest) = path.split_once('/').unwrap_or((path, ""));
            if s.transit_mounts.contains(mount) {
                if let Some(name) = rest.strip_prefix("encrypt/") {
                    return if s.transit.contains_key(name) { "update" } else { "create" };
                }
            }
            "update"
        }
    }
}

fn handle(s: &mut State, method: &str, path: &str, token: Option<&str>, body: &Value) -> (u16, Value) {
    if s.down {
        return errors(503, "Vault is sealed");
    }
    if let Some((prefix, nth)) = s.unavailable_from.clone() {
        if format!("{method} {path}").starts_with(&prefix) {
            s.unavailable_seen += 1;
            if s.unavailable_seen >= nth {
                s.down = true;
                return errors(503, "Vault is sealed");
            }
        }
    }
    let login_at = path.strip_prefix("auth/").and_then(|p| p.strip_suffix("/login"));
    match (method, login_at.and_then(|m| s.auth_mounts.get(m).copied())) {
        ("POST", Some("approle")) => {
            let (r, sid) = (body["role_id"].as_str().unwrap_or(""), body["secret_id"].as_str().unwrap_or(""));
            return if s.approle.get(r).is_some_and(|x| x == sid) {
                // Used up by its one login.
                if s.single_use.contains(r) {
                    s.approle.remove(r);
                }
                login(s)
            } else {
                s.logins_refused.push(format!("{method} {path}"));
                errors(400, "invalid role or secret ID")
            };
        }
        ("POST", Some(_)) => {
            let (r, jwt) = (body["role"].as_str().unwrap_or(""), body["jwt"].as_str().unwrap_or(""));
            return if s.kubernetes.get(r).is_some_and(|x| x == jwt) {
                login(s)
            } else {
                s.logins_refused.push(format!("{method} {path}"));
                errors(403, "permission denied")
            };
        }
        _ => {}
    }
    let Some(token) = token else {
        return errors(403, "permission denied");
    };
    let now = Instant::now();
    let live = s.static_tokens.contains(token) || s.tokens.get(token).is_some_and(|e| *e > now);
    if !live {
        return errors(403, "permission denied");
    }
    let refused = !s.static_tokens.contains(token)
        && s.grants.as_ref().is_some_and(|grants| !permitted(grants, capability(s, method, path), path, body));
    if refused {
        s.refused_by_policy.push(format!("{method} {path}"));
        return errors(403, "permission denied");
    }
    match (method, path) {
        ("GET", "auth/token/lookup-self") => {
            let ttl = s.tokens.get(token).map_or(0, |e| e.saturating_duration_since(now).as_secs());
            return (200, json!({ "data": { "ttl": ttl, "renewable": ttl > 0 } }));
        }
        ("POST", "auth/token/renew-self") => {
            if s.static_tokens.contains(token) {
                return errors(400, "token is not renewable");
            }
            // Never past the token's maximum from its login.
            let mut until = now + s.token_ttl;
            if let (Some(max), Some(issued)) = (s.token_max_ttl, s.issued.get(token)) {
                until = until.min(*issued + max);
            }
            s.tokens.insert(token.to_string(), until);
            return (
                200,
                json!({ "auth": { "client_token": token, "lease_duration": until.saturating_duration_since(now).as_secs(), "renewable": true } }),
            );
        }
        _ => {}
    }
    // KV version 2, at every mount it is served at: the longest that names
    // the path, so a mount of several segments — one of them `data` — is
    // told from a shorter one.
    let kv_mount = s
        .kv_mounts
        .iter()
        .filter(|m| path.strip_prefix(m.as_str()).is_some_and(|r| r.starts_with("/data/") || r.starts_with("/metadata/")))
        .max_by_key(|m| m.len())
        .cloned();
    if let Some(rest) = kv_mount.as_deref().and_then(|m| path.strip_prefix(m)).and_then(|r| r.strip_prefix("/metadata/")) {
        let at = format!("{}/data/{rest}", kv_mount.as_deref().unwrap_or("secret"));
        if s.denied.contains(&at) {
            return errors(403, "permission denied");
        }
        return match s.kv_versions.get(&at) {
            Some(v) => (200, json!({ "data": { "current_version": v } })),
            None => (404, json!({ "errors": [] })),
        };
    }
    if let Some(rest) = kv_mount.as_deref().and_then(|m| path.strip_prefix(m)).and_then(|r| r.strip_prefix("/data/")) {
        if s.denied.contains(path) {
            return errors(403, "permission denied");
        }
        let _ = rest;
        let version = s.kv_versions.get(path).copied().unwrap_or(0);
        return match method {
            // A write: a check-and-set one names the version it was read at,
            // 0 for one not yet written, as OpenBao's KV version 2 does.
            "POST" | "PUT" => {
                if let Some(cas) = body["options"]["cas"].as_u64() {
                    if cas != version {
                        return errors(
                            400,
                            &format!("check-and-set parameter did not match the current version ({cas} named, {version} current)"),
                        );
                    }
                }
                let fields: BTreeMap<String, String> = body["data"]
                    .as_object()
                    .map(|o| o.iter().map(|(k, v)| (k.clone(), v.as_str().map_or_else(|| v.to_string(), str::to_string))).collect())
                    .unwrap_or_default();
                s.kv.insert(path.to_string(), fields);
                s.kv_versions.insert(path.to_string(), version + 1);
                (200, json!({ "data": { "version": version + 1 } }))
            }
            _ => match (s.kv.get(path), s.kv_versions.get(path)) {
                (Some(fields), _) => (200, json!({ "data": { "data": fields, "metadata": { "version": version } } })),
                // Deleted, its versions kept: KV version 2 answers with the
                // deleted version's metadata — or, told to, with none.
                (None, Some(_)) if s.deleted_without_metadata => (404, json!({ "errors": [] })),
                (None, Some(v)) => (
                    404,
                    json!({ "data": { "data": null, "metadata": { "version": v, "deletion_time": "2026-10-17T00:00:00Z", "destroyed": false } } }),
                ),
                (None, None) => (404, json!({ "errors": [] })),
            },
        };
    }
    let (mount, rest) = path.split_once('/').unwrap_or((path, ""));
    if s.pki_mounts.contains(mount) {
        return pki(s, method, rest, body);
    }
    if !s.transit_mounts.contains(mount) {
        return errors(404, "no handler for route");
    }
    let (op, name) = rest.split_once('/').unwrap_or((rest, ""));
    let (name, sub) = name.split_once('/').unwrap_or((name, ""));
    if s.denied.contains(name) {
        return errors(403, "permission denied");
    }
    match (method, op, sub) {
        ("POST", "keys", "") => {
            s.transit.entry(name.into()).or_insert_with(|| TransitKey {
                versions: vec![new_dek()],
                deletion_allowed: false,
            });
            (204, Value::Null)
        }
        ("GET", "keys", "") => match s.transit.get(name) {
            Some(k) => (200, json!({ "data": { "latest_version": k.versions.len() } })),
            None => errors(404, "no such key"),
        },
        // A missing key's config and delete answer as OpenBao's transit
        // handler does: a 400 (`logical.ErrInvalidRequest`) with its message,
        // not a 404 — what a retried shred meets once its key is gone.
        ("POST", "keys", "config") => match s.transit.get_mut(name) {
            Some(k) => {
                if let Some(d) = body["deletion_allowed"].as_bool() {
                    k.deletion_allowed = d;
                }
                (204, Value::Null)
            }
            None => errors(400, &format!("no existing key named {name} could be found")),
        },
        ("POST", "keys", "rotate") => match s.transit.get_mut(name) {
            Some(k) => {
                k.versions.push(new_dek());
                (204, Value::Null)
            }
            None => errors(404, "no such key"),
        },
        ("DELETE", "keys", "") => match s.transit.get(name) {
            Some(k) if k.deletion_allowed => {
                s.transit.remove(name);
                (204, Value::Null)
            }
            Some(_) => errors(400, "deletion is not allowed for this key"),
            None => errors(400, &format!("error deleting policy {name}: could not delete key; not found")),
        },
        ("POST", "encrypt", "") => {
            let key = s.transit.entry(name.into()).or_insert_with(|| TransitKey {
                versions: vec![new_dek()],
                deletion_allowed: false,
            });
            let Ok(plain) = B64.decode(body["plaintext"].as_str().unwrap_or("")) else {
                return errors(400, "plaintext is not base64");
            };
            let ad = B64.decode(body["associated_data"].as_str().unwrap_or("")).unwrap_or_default();
            let version = key.versions.len();
            let dek = Arc::clone(&key.versions[version - 1]);
            s.next += 1;
            let mut sealer = Sealer::shared(dek, StreamId(s.next as u32));
            let env = sealer.seal_bound(&Secret::new(plain), &ad);
            (
                200,
                json!({ "data": { "ciphertext": format!("vault:v{version}:{}", B64.encode(env.iter().copied().collect::<Vec<u8>>())), "key_version": version } }),
            )
        }
        ("POST", "decrypt", "") => {
            let Some(key) = s.transit.get(name) else {
                return errors(400, "encryption key not found");
            };
            let ct = body["ciphertext"].as_str().unwrap_or("");
            let Some((version, b64)) = ct
                .strip_prefix("vault:v")
                .and_then(|r| r.split_once(':'))
                .and_then(|(v, b)| v.parse::<usize>().ok().map(|v| (v, b)))
            else {
                return errors(400, "invalid ciphertext");
            };
            let Some(dek) = version.checked_sub(1).and_then(|i| key.versions.get(i)) else {
                return errors(400, "invalid key version");
            };
            let ad = B64.decode(body["associated_data"].as_str().unwrap_or("")).unwrap_or_default();
            let Ok(env) = B64.decode(b64) else {
                return errors(400, "invalid ciphertext");
            };
            match engram_crypto::open_bound(dek, &env, &ad) {
                Ok(p) => (200, json!({ "data": { "plaintext": B64.encode(p.expose()) } })),
                Err(_) => errors(400, "cipher: message authentication failed"),
            }
        }
        _ => errors(404, "no handler for route"),
    }
}

fn pki(s: &mut State, method: &str, rest: &str, body: &Value) -> (u16, Value) {
    let ttl_secs = body["ttl"]
        .as_str()
        .and_then(|t| t.strip_suffix('s'))
        .and_then(|n| n.parse::<i64>().ok())
        .unwrap_or(3600);
    let not_after = time::OffsetDateTime::now_utc() + time::Duration::seconds(ttl_secs);
    match (method, rest.split_once('/').map(|(op, _)| op)) {
        ("POST", Some("sign")) => {
            let Ok(mut csr) = rcgen::CertificateSigningRequestParams::from_pem(body["csr"].as_str().unwrap_or("")) else {
                return errors(400, "the CSR does not parse");
            };
            csr.params.not_before = time::OffsetDateTime::now_utc() - time::Duration::minutes(1);
            csr.params.not_after = not_after;
            csr.params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
            let Ok(cert) = csr.signed_by(&s.ca) else {
                return errors(400, "the CSR could not be signed");
            };
            (
                200,
                json!({ "data": {
                    "certificate": cert.pem(),
                    "issuing_ca": s.ca.pem(),
                    "ca_chain": [s.ca.pem()],
                    "expiration": not_after.unix_timestamp(),
                } }),
            )
        }
        ("POST", Some("issue")) => {
            s.private_keys_returned += 1;
            (200, json!({ "data": { "private_key": "-----BEGIN PRIVATE KEY-----" } }))
        }
        _ => errors(404, "no handler for route"),
    }
}
