//! The OpenBao client: one authenticated session with a server, shared by the
//! Transit custodian, secret references and certificate signing.
//!
//! **Trust is configured, never assumed.** An `https` address is verified
//! against the authority the configuration names, with the `ring` provider —
//! the same backend as everything else in the tree. Nothing falls back to a
//! bundled root store. Plain `http` is accepted only for a loopback address,
//! which is what a development server and the tests use.
//!
//! **Authentication.** A static token (development only: it cannot be renewed
//! past its own lifetime, and it sits in a file or the environment), AppRole
//! (a role id and a secret id, read again at every login), or Kubernetes (the
//! pod's service-account token, read again at every login). A renewable login is renewed at two thirds of its lease by a thread
//! of this crate's own, and logged in again when renewal fails; a request
//! refused for a token that has just expired logs in once and retries.
//!
//! **Failure is `Unavailable`.** A refused connection, a timeout, a 5xx, a 429,
//! a sealed server, a 403 on a key path — every one of them is something that
//! may be fixed a minute from now, and the key ring maps them to
//! `KeyError::Unavailable`, never to a destroyed key.

use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use engram_observe::{counted, sometimes};
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// Where an AppRole secret id comes from: read at every login, never kept
/// from one to the next, so a verifier that hands out single-use secret ids
/// keeps a fresh one where it is read from, and the server's next login —
/// after a renewal that failed, or a request refused for a token gone — logs
/// in with that one. Its `Debug` names no credential.
#[derive(Clone)]
pub struct SecretId(Arc<dyn Fn() -> Result<Zeroizing<String>, String> + Send + Sync>);

impl SecretId {
    /// One secret id, the same at every login: for a caller that holds the
    /// value itself.
    pub fn fixed(value: Zeroizing<String>) -> SecretId {
        SecretId(Arc::new(move || Ok(value.clone())))
    }

    /// The secret id `read` answers, asked at every login: a reference to a
    /// file a verifier rewrites, read again each time.
    pub fn read_by(read: impl Fn() -> Result<Zeroizing<String>, String> + Send + Sync + 'static) -> SecretId {
        SecretId(Arc::new(read))
    }

    /// The secret id now, or why it could not be read.
    fn read(&self) -> Result<Zeroizing<String>, BaoError> {
        (self.0)().map_err(|e| BaoError::Misconfigured(format!("the AppRole secret id could not be read: {e}")))
    }
}

impl std::fmt::Debug for SecretId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretId(<redacted>)")
    }
}

/// How the client authenticates.
pub enum BaoAuth {
    /// A token, used as it is. For development: it is renewed while it is
    /// renewable, and never replaced when it expires.
    Token(Zeroizing<String>),
    /// AppRole: the role id is an identifier, the secret id a credential,
    /// read at every login.
    AppRole {
        /// The auth mount, `approle` by default.
        mount: String,
        /// The role id.
        role_id: String,
        /// The secret id, read at every login.
        secret_id: SecretId,
    },
    /// Kubernetes: the pod's service-account token, re-read at every login
    /// because the kubelet rotates it.
    Kubernetes {
        /// The auth mount, `kubernetes` by default.
        mount: String,
        /// The role the server maps the service account to.
        role: String,
        /// The token file.
        jwt_path: PathBuf,
    },
}

impl std::fmt::Debug for BaoAuth {
    /// Names the method, never the credential.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BaoAuth::Token(_) => f.write_str("BaoAuth::Token(<redacted>)"),
            BaoAuth::AppRole { mount, role_id, .. } => {
                write!(f, "BaoAuth::AppRole {{ mount: {mount:?}, role_id: {role_id:?}, secret_id: <redacted> }}")
            }
            BaoAuth::Kubernetes { mount, role, jwt_path } => write!(
                f,
                "BaoAuth::Kubernetes {{ mount: {mount:?}, role: {role:?}, jwt_path: {jwt_path:?} }}"
            ),
        }
    }
}

/// Where the server is and how to reach it.
#[derive(Debug)]
pub struct BaoSettings {
    /// `https://bao.example:8200`, or `http://127.0.0.1:8200` on loopback.
    pub address: String,
    /// An OpenBao namespace, sent on every request.
    pub namespace: Option<String>,
    /// The authority an `https` address is verified against, as PEM.
    pub ca_pem: Option<Vec<u8>>,
    /// How to authenticate.
    pub auth: BaoAuth,
    /// The longest a request may take, connection included.
    pub timeout: Duration,
}

/// Why a request did not succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaoError {
    /// The server could not be reached, or answered that it could not serve:
    /// a transport failure, a timeout, a 5xx, a 429, a sealed server.
    Unreachable(String),
    /// The server refused this client: a 401 or 403.
    Denied(String),
    /// The server answered and refused the request itself: a 400.
    Refused(String),
    /// Nothing at that path: a 404.
    NotFound(String),
    /// The configuration cannot work: an `http` address off loopback, an
    /// unreadable authority, a login answered without a token.
    Misconfigured(String),
}

impl std::fmt::Display for BaoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BaoError::Unreachable(d) => write!(f, "OpenBao is unreachable: {d}"),
            BaoError::Denied(d) => write!(f, "OpenBao denied the request: {d}"),
            BaoError::Refused(d) => write!(f, "OpenBao refused the request: {d}"),
            BaoError::NotFound(d) => write!(f, "OpenBao has nothing at {d}"),
            BaoError::Misconfigured(d) => write!(f, "the OpenBao configuration cannot work: {d}"),
        }
    }
}

impl std::error::Error for BaoError {}

struct Token {
    value: Zeroizing<String>,
    /// When to renew; `None` for a token that does not expire or cannot be
    /// renewed.
    renew_at: Option<Instant>,
    renewable: bool,
}

/// An authenticated OpenBao session. Cheap to share: every request takes the
/// current token under a read lock and nothing else.
pub struct BaoClient {
    base: String,
    namespace: Option<String>,
    auth: BaoAuth,
    agent: ureq::Agent,
    token: RwLock<Option<Token>>,
}

/// Whether `address`'s host is loopback — the only place plain HTTP is
/// accepted.
fn loopback_http(address: &str) -> bool {
    let Some(rest) = address.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or("");
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => host.rsplit_once(':').map_or(host, |(h, _)| h),
    };
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

impl BaoClient {
    /// Connect and authenticate. Fails if the address or its authority cannot
    /// be used, or if the first login fails — a server that cannot reach its
    /// custodian at boot refuses to start rather than serving without keys.
    pub fn connect(settings: BaoSettings) -> Result<Arc<BaoClient>, BaoError> {
        let base = settings.address.trim_end_matches('/').to_string();
        let https = base.starts_with("https://");
        if !https && !loopback_http(&base) {
            return Err(BaoError::Misconfigured(format!(
                "{base} is neither https nor a loopback http address"
            )));
        }
        let mut tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()));
        if https {
            let pem = settings.ca_pem.as_ref().ok_or_else(|| {
                BaoError::Misconfigured(format!("{base} is https and no authority is configured to verify it"))
            })?;
            let mut roots = Vec::new();
            for item in ureq::tls::parse_pem(pem) {
                match item {
                    Ok(ureq::tls::PemItem::Certificate(c)) => roots.push(c),
                    Ok(_) => {}
                    Err(e) => return Err(BaoError::Misconfigured(format!("the OpenBao authority: {e}"))),
                }
            }
            if roots.is_empty() {
                return Err(BaoError::Misconfigured("the OpenBao authority holds no certificate".into()));
            }
            tls = tls.root_certs(ureq::tls::RootCerts::Specific(Arc::new(roots)));
        }
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .tls_config(tls.build())
                .timeout_global(Some(settings.timeout))
                .http_status_as_error(false)
                .build(),
        );
        let client = Arc::new(BaoClient {
            base,
            namespace: settings.namespace,
            auth: settings.auth,
            agent,
            token: RwLock::new(None),
        });
        client.login()?;
        Ok(client)
    }

    /// Log in, or adopt the static token, replacing whatever was held.
    fn login(&self) -> Result<(), BaoError> {
        let (path, body) = match &self.auth {
            BaoAuth::Token(t) => {
                // Look the token up, so an expired or wrong one fails at boot,
                // and learn whether and when it renews.
                *self.token.write().unwrap_or_else(|e| e.into_inner()) = Some(Token {
                    value: t.clone(),
                    renew_at: None,
                    renewable: false,
                });
                let v = self.request("GET", "auth/token/lookup-self", None)?;
                let ttl = v["data"]["ttl"].as_u64().unwrap_or(0);
                let renewable = v["data"]["renewable"].as_bool().unwrap_or(false);
                *self.token.write().unwrap_or_else(|e| e.into_inner()) = Some(Token {
                    value: t.clone(),
                    renew_at: (renewable && ttl > 0).then(|| Instant::now() + Duration::from_secs(ttl * 2 / 3)),
                    renewable,
                });
                return Ok(());
            }
            BaoAuth::AppRole {
                mount,
                role_id,
                secret_id,
            } => {
                let secret_id = secret_id.read()?;
                (
                    format!("auth/{mount}/login"),
                    json!({ "role_id": role_id, "secret_id": secret_id.as_str() }),
                )
            }
            BaoAuth::Kubernetes {
                mount,
                role,
                jwt_path,
            } => {
                let jwt = Zeroizing::new(
                    std::fs::read_to_string(jwt_path)
                        .map_err(|e| BaoError::Misconfigured(format!("{}: {e}", jwt_path.display())))?,
                );
                (
                    format!("auth/{mount}/login"),
                    json!({ "role": role, "jwt": jwt.trim() }),
                )
            }
        };
        let v = self.send("POST", &path, Some(body), None)?;
        self.adopt(&v)?;
        counted!("bao.logins");
        Ok(())
    }

    /// Take the token a login or a renewal answered with.
    fn adopt(&self, v: &Value) -> Result<(), BaoError> {
        let auth = &v["auth"];
        let token = auth["client_token"]
            .as_str()
            .ok_or_else(|| BaoError::Misconfigured("a login was answered without a token".into()))?;
        let lease = auth["lease_duration"].as_u64().unwrap_or(0);
        let renewable = auth["renewable"].as_bool().unwrap_or(false);
        *self.token.write().unwrap_or_else(|e| e.into_inner()) = Some(Token {
            value: Zeroizing::new(token.to_string()),
            renew_at: (lease > 0).then(|| Instant::now() + Duration::from_secs(lease * 2 / 3)),
            renewable,
        });
        Ok(())
    }

    /// Renew the token if it is due: renew-self while it is renewable, log in
    /// again otherwise or when renewal fails. Returns when to look again.
    pub fn renew_if_due(&self) -> Duration {
        let (due, renewable) = match self.token.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
            Some(t) => (t.renew_at, t.renewable),
            None => (Some(Instant::now()), false),
        };
        let Some(at) = due else {
            return Duration::from_secs(60);
        };
        let now = Instant::now();
        if at > now {
            return (at - now).min(Duration::from_secs(60));
        }
        let renewed = renewable
            && self
                .request("POST", "auth/token/renew-self", Some(json!({})))
                .and_then(|v| self.adopt(&v))
                .is_ok();
        if renewed {
            sometimes!("bao.a token was renewed", true);
            counted!("bao.token renewals");
            return Duration::from_secs(1);
        }
        if matches!(self.auth, BaoAuth::Token(_)) {
            // A static token cannot be replaced; it lives out its lifetime.
            let mut t = self.token.write().unwrap_or_else(|e| e.into_inner());
            if let Some(t) = t.as_mut() {
                t.renew_at = None;
            }
            return Duration::from_secs(60);
        }
        match self.login() {
            Ok(()) => {
                sometimes!("bao.a login was repeated when renewal was not possible", true);
                Duration::from_secs(1)
            }
            Err(_) => {
                counted!("bao.logins failed");
                Duration::from_secs(5)
            }
        }
    }

    /// Keep the token renewed, on a thread of this crate's own, for the life
    /// of the process.
    pub fn start_renewal(self: &Arc<Self>) {
        let me = Arc::clone(self);
        std::thread::Builder::new()
            .name("bao-renew".into())
            .spawn(move || {
                loop {
                    let wait = me.renew_if_due();
                    std::thread::sleep(wait);
                }
            })
            .expect("spawn the OpenBao token renewal");
    }

    /// `method` `path` (after `/v1/`) with `body`, authenticated. A 403 on a
    /// login-based session logs in once and retries, for the token that
    /// expired between renewals.
    pub fn request(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value, BaoError> {
        self.request_in(self.namespace.as_deref(), method, path, body)
    }

    /// [`BaoClient::request`] in `namespace` rather than the client's own —
    /// a tenant's namespace, where the tenant has granted this server's
    /// identity a policy.
    pub fn request_in(
        &self,
        namespace: Option<&str>,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, BaoError> {
        let (status, v) = self.request_answered_in(namespace, method, path, body)?;
        answered(method, path, status, v)
    }

    /// [`BaoClient::request_in`], with whatever OpenBao answered — its
    /// status and its body, an error's included — or why it did not answer.
    fn request_answered_in(
        &self,
        namespace: Option<&str>,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<(u16, Value), BaoError> {
        let token = self
            .token
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|t| t.value.clone());
        let (status, v) = self.send_answered_in(namespace, method, path, body.clone(), token.as_deref().map(String::as_str))?;
        if matches!(status, 401 | 403) && !matches!(self.auth, BaoAuth::Token(_)) && errors_of(&v).contains("permission denied") {
            sometimes!("bao.a denied request logged in again and was retried", true);
            // A login that fails is answered as the refusal it was to retry
            // (ledger L-2090): under a secret id minted for one login the
            // second fails, and its error alone did not say what the policy
            // refused.
            if let Err(relogin) = self.login() {
                sometimes!("bao.a denied request's login again failed, and the request was named", true);
                return Err(BaoError::Denied(format!(
                    "{method} {path}: {status} {}; logging in again to retry it failed: {relogin}",
                    errors_of(&v)
                )));
            }
            let token = self
                .token
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|t| t.value.clone());
            return self.send_answered_in(namespace, method, path, body, token.as_deref().map(String::as_str));
        }
        Ok((status, v))
    }

    fn send(&self, method: &str, path: &str, body: Option<Value>, token: Option<&str>) -> Result<Value, BaoError> {
        self.send_in(self.namespace.as_deref(), method, path, body, token)
    }

    fn send_in(
        &self,
        namespace: Option<&str>,
        method: &str,
        path: &str,
        body: Option<Value>,
        token: Option<&str>,
    ) -> Result<Value, BaoError> {
        let (status, v) = self.send_answered_in(namespace, method, path, body, token)?;
        answered(method, path, status, v)
    }

    /// One request, and whatever OpenBao answered: its status and its body,
    /// an error's included. Only a request that got no answer is an error
    /// here ([`BaoError::Unreachable`]).
    fn send_answered_in(
        &self,
        namespace: Option<&str>,
        method: &str,
        path: &str,
        body: Option<Value>,
        token: Option<&str>,
    ) -> Result<(u16, Value), BaoError> {
        let url = format!("{}/v1/{}", self.base, path.trim_start_matches('/'));
        let headers = |mut h: Vec<(&'static str, String)>| {
            if let Some(t) = token {
                h.push(("X-Vault-Token", t.to_string()));
            }
            if let Some(n) = namespace {
                h.push(("X-Vault-Namespace", n.to_string()));
            }
            h
        };
        // A TLS refusal in words (ledger L-1887), anything else as the
        // client put it.
        let unreachable = |e: ureq::Error| match tls_refusal(&e) {
            Some(words) => BaoError::Unreachable(format!("{method} {path}: the TLS handshake was refused: {words}")),
            None => BaoError::Unreachable(format!("{method} {path}: {e}")),
        };
        let mut resp = match method {
            "GET" | "DELETE" | "LIST" => {
                let mut r = match method {
                    "GET" => self.agent.get(&url),
                    "DELETE" => self.agent.delete(&url),
                    _ => self.agent.get(&format!("{url}?list=true")),
                };
                for (k, v) in headers(Vec::new()) {
                    r = r.header(k, v);
                }
                r.call().map_err(unreachable)?
            }
            _ => {
                let mut r = self.agent.post(&url);
                for (k, v) in headers(Vec::new()) {
                    r = r.header(k, v);
                }
                r.send_json(body.unwrap_or_else(|| json!({}))).map_err(unreachable)?
            }
        };
        let status = resp.status().as_u16();
        let text = resp.body_mut().read_to_string().unwrap_or_default();
        let v: Value = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(Value::Null)
        };
        Ok((status, v))
    }

    /// A KV version 2 secret's `field`: `path` names it in full — `secret/data/engram`.
    pub fn kv_read(&self, path: &str, field: &str) -> Result<Zeroizing<Vec<u8>>, BaoError> {
        let v = self.request("GET", path, None)?;
        let value = v["data"]["data"][field]
            .as_str()
            .ok_or_else(|| BaoError::NotFound(format!("{path}#{field}")))?;
        Ok(Zeroizing::new(value.as_bytes().to_vec()))
    }

    /// A KV version 2 secret's fields and the version a check-and-set write
    /// of it names next: the secret `key` of the KV version 2 engine mounted
    /// at `mount` — `secret` and `engram`, read at `secret/data/engram`. The
    /// mount and the key are named apart, so a mount with a `data` segment
    /// of its own (`team/data`) is never taken for a shorter one.
    ///
    /// A secret never written has no fields and is at version 0. One whose
    /// newest version was deleted — `bao kv delete`, the default delete,
    /// which keeps the count of its versions — answers `404` too, with the
    /// metadata of the version it deleted: it has no fields, and is at that
    /// version, which a write must name, never 0. Where the answer carries
    /// no metadata, the secret's own metadata (`secret/metadata/engram`)
    /// says where its versions are, when it can be read.
    pub fn kv_read_versioned(&self, mount: &str, key: &str) -> Result<KvVersioned, BaoError> {
        let path = format!("{mount}/data/{key}");
        let (status, v) = self.request_answered_in(self.namespace.as_deref(), "GET", &path, None)?;
        if status == 404 {
            let version = match v["data"]["metadata"]["version"].as_u64() {
                Some(version) => {
                    counted!("bao.kv secrets read deleted, their version kept");
                    version
                }
                None => self.kv_current_version(mount, key)?,
            };
            return Ok(KvVersioned { fields: None, version });
        }
        let v = answered("GET", &path, status, v)?;
        let fields = v["data"]["data"].as_object().cloned().unwrap_or_default();
        let version = v["data"]["metadata"]["version"]
            .as_u64()
            .ok_or_else(|| BaoError::Unreachable(format!("GET {path}: answered without a version")))?;
        Ok(KvVersioned {
            fields: Some(fields),
            version,
        })
    }

    /// The newest version KV version 2's metadata of the secret `key` at
    /// `mount` records (`<mount>/metadata/<key>`) — 0 for a secret it holds
    /// no metadata of. Metadata this identity may not read is taken for
    /// none: a write that names the wrong version is refused by its
    /// check-and-set, never made.
    fn kv_current_version(&self, mount: &str, key: &str) -> Result<u64, BaoError> {
        match self.request("GET", &format!("{mount}/metadata/{key}"), None) {
            Ok(m) => Ok(m["data"]["current_version"].as_u64().unwrap_or(0)),
            Err(BaoError::NotFound(_) | BaoError::Denied(_)) => Ok(0),
            Err(e) => Err(e),
        }
    }

    /// Write `fields` to the KV version 2 secret `key` at `mount` only if it
    /// is still at `version` — `0` for one not yet written: OpenBao's
    /// check-and-set. The secret's new version. A secret another writer
    /// moved since is refused ([`BaoError::Refused`], naming the
    /// check-and-set), never overwritten.
    pub fn kv_write_cas(&self, mount: &str, key: &str, fields: Value, version: u64) -> Result<u64, BaoError> {
        let path = format!("{mount}/data/{key}");
        let path = path.as_str();
        let v = self.request("POST", path, Some(json!({ "options": { "cas": version }, "data": fields })))?;
        counted!("bao.kv check-and-set writes");
        v["data"]["version"]
            .as_u64()
            .ok_or_else(|| BaoError::Unreachable(format!("POST {path}: answered without a version")))
    }
}

/// A KV version 2 secret as read ([`BaoClient::kv_read_versioned`]).
#[derive(Debug, Clone, PartialEq)]
pub struct KvVersioned {
    /// Its fields; `None` when there is nothing to read — never written, or
    /// its newest version deleted.
    pub fields: Option<serde_json::Map<String, Value>>,
    /// The version a check-and-set write names next: 0 for a secret never
    /// written, else its newest version, a deleted one included.
    pub version: u64,
}

/// The `errors` OpenBao answered with, joined.
fn errors_of(v: &Value) -> String {
    v["errors"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("; "))
        .unwrap_or_default()
}

/// What OpenBao answered `method` `path` with, as the client reports it: the
/// body of a success, or the error its status is.
fn answered(method: &str, path: &str, status: u16, v: Value) -> Result<Value, BaoError> {
    let detail = || format!("{method} {path}: {status} {}", errors_of(&v));
    match status {
        200..=299 => Ok(v),
        400 => Err(BaoError::Refused(detail())),
        401 | 403 => Err(BaoError::Denied(detail())),
        404 => Err(BaoError::NotFound(detail())),
        _ => Err(BaoError::Unreachable(detail())),
    }
}

/// The words for the TLS refusal `e` is, if it is one (ledger L-1887): a
/// chain through a distrusted key, an expired or unverifiable certificate,
/// one not for the name asked, as an operator reads them, where the client
/// said rustls's and webpki's names for them
/// (`invalid peer certificate: Other(OtherError(CertDistrusted))`).
fn tls_refusal(e: &ureq::Error) -> Option<&'static str> {
    let refused: &rustls::Error = match e {
        ureq::Error::Rustls(r) => r,
        ureq::Error::Io(io) => io.get_ref()?.downcast_ref::<rustls::Error>()?,
        _ => return None,
    };
    use rustls::{CertificateError as C, Error as E};
    Some(match refused {
        E::InvalidCertificate(C::Other(o)) if o.0.downcast_ref::<webpki::Error>() == Some(&webpki::Error::CertDistrusted) => {
            "a certificate on its chain holds a distrusted public key, an authority's whose private key is known \
             (RUSTSEC-2026-0382)"
        }
        E::InvalidCertificate(C::Expired | C::ExpiredContext { .. }) => "its certificate has expired",
        E::InvalidCertificate(C::NotValidYet | C::NotValidYetContext { .. }) => "its certificate is not valid yet",
        E::InvalidCertificate(C::UnknownIssuer) => "its certificate's chain leads to no authority this client trusts",
        E::InvalidCertificate(C::NotValidForName | C::NotValidForNameContext { .. }) => {
            "its certificate is not for the name asked"
        }
        E::InvalidCertificate(C::Revoked) => "its certificate is revoked",
        E::InvalidCertificate(_) => "its certificate does not verify",
        E::AlertReceived(_) => "it ended the handshake with an alert",
        _ => "its TLS handshake failed",
    })
}

#[cfg(test)]
mod tests {

    /// A TLS refusal is said in words (ledger L-1887), however the client
    /// carried it: as rustls's error or inside an I/O error, as a chain
    /// through a distrusted key webpki passes through rustls, and as an
    /// expired certificate. Anything else is no TLS refusal.
    #[test]
    fn a_tls_refusal_is_said_in_words() {
        let distrusted = || {
            rustls::Error::InvalidCertificate(rustls::CertificateError::Other(rustls::OtherError(std::sync::Arc::new(
                webpki::Error::CertDistrusted,
            ))))
        };
        for e in [
            ureq::Error::Rustls(distrusted()),
            ureq::Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, distrusted())),
        ] {
            let said = tls_refusal(&e).unwrap_or("none");
            assert!(said.contains("holds a distrusted public key"), "{e}: {said}");
        }
        let expired = ureq::Error::Rustls(rustls::Error::InvalidCertificate(rustls::CertificateError::Expired));
        assert_eq!(tls_refusal(&expired), Some("its certificate has expired"));
        assert_eq!(tls_refusal(&ureq::Error::HostNotFound), None);
    }
    use super::*;

    #[test]
    fn plain_http_is_accepted_only_on_loopback() {
        for ok in ["http://127.0.0.1:8200", "http://localhost:8200", "http://[::1]:8200", "http://127.0.0.2/"] {
            assert!(loopback_http(ok), "{ok}");
        }
        for bad in ["http://10.0.0.1:8200", "http://bao.example:8200", "https://127.0.0.1:8200", "http://127.0.0.1.example"] {
            assert!(!loopback_http(bad), "{bad}");
        }
    }
}
