//! The server's embedding providers — the remediation plan's D6, the half the
//! engine cannot have: the network. The engine calls an
//! [`engram_graph::embed::Embedder`] by name (`ai.text.embed(text, provider,
//! {space})`); this module builds the providers from the command line and
//! installs them on every graph.
//!
//! # Resilience, because the provider is a remote service
//!
//! * **A circuit breaker.** After [`BREAKER_FAILURES`] consecutive failures
//!   the provider is not called for [`BREAKER_COOL_OFF`]; then one trial call
//!   decides. While it is open every call answers `Unavailable` at once — the
//!   application falls back to lexical retrieval instead of queueing behind a
//!   dead pod.
//! * **A timeout** on every request (`--embed-timeout-ms`).
//! * **Bounded concurrency** — at most `max_inflight` requests at once; past
//!   that a call is `Unavailable`, not queued.
//! * **A rate limit** — a token bucket of `rate_per_sec` texts per second.
//! * **Batching** — at most `batch_max` texts per request.
//!
//! # Audit
//!
//! Every call is logged with the provider, the space, how many texts and a
//! BLAKE3 digest of them — never the text itself.
//!
//! # Transport
//!
//! `ureq` over `rustls` with `ring`, built as the security milestone's
//! OpenBao client builds its agent: `https` verified against an authority
//! that is CONFIGURED (`--embed-ca-file`), or plain `http` to a loopback
//! address only. Nothing else is accepted, so a capability token never
//! crosses a network in clear.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_graph::embed::{EmbedError, Embedded, Embedder};
use engram_observe::escape_for_log;

/// Consecutive failures that open the circuit.
pub const BREAKER_FAILURES: u32 = 5;
/// How long an open circuit stays open before one trial call.
pub const BREAKER_COOL_OFF: Duration = Duration::from_secs(30);

/// A circuit breaker: closed, open until a time, or half-open (one trial).
#[derive(Debug, Default)]
pub struct Breaker {
    failures: u32,
    open_until: Option<Instant>,
    trial: bool,
}

impl Breaker {
    /// Whether a call may go out now. An open circuit whose cool-off has
    /// passed lets exactly one trial through.
    pub fn admit(&mut self, now: Instant) -> bool {
        match self.open_until {
            None => true,
            Some(t) if now < t => false,
            Some(_) if self.trial => false,
            Some(_) => {
                self.trial = true;
                true
            }
        }
    }

    /// A call succeeded: the circuit closes.
    pub fn succeeded(&mut self) {
        *self = Breaker::default();
    }

    /// A call failed: count it, and open (or re-open) the circuit.
    pub fn failed(&mut self, now: Instant) {
        self.failures += 1;
        self.trial = false;
        if self.failures >= BREAKER_FAILURES || self.open_until.is_some() {
            self.open_until = Some(now + BREAKER_COOL_OFF);
        }
    }

    /// Whether the circuit is open (calls refused without trying).
    pub fn is_open(&self, now: Instant) -> bool {
        self.open_until.is_some_and(|t| now < t)
    }
}

/// A token bucket: `rate` tokens a second, holding at most `rate`.
#[derive(Debug)]
pub struct Bucket {
    rate: f64,
    tokens: f64,
    at: Instant,
}

impl Bucket {
    /// A full bucket of `rate` a second.
    pub fn new(rate: f64, now: Instant) -> Bucket {
        Bucket {
            rate,
            tokens: rate,
            at: now,
        }
    }

    /// Take `n` tokens, if there are that many.
    pub fn take(&mut self, n: f64, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + dt * self.rate).min(self.rate.max(n));
        self.at = now;
        if self.tokens >= n {
            self.tokens -= n;
            true
        } else {
            false
        }
    }
}

/// One `--embed-provider`'s settings.
#[derive(Clone, Debug)]
pub struct ProviderSettings {
    /// The name `ai.text.embed` calls it by, e.g. `embed-pod`.
    pub name: String,
    /// The service's base URL, `https://…` or a loopback `http://…`.
    pub url: String,
    /// The embedding space it answers in, e.g. `bgem3@1`.
    pub space: String,
    /// The model name the request carries.
    pub model: String,
    /// The authority an `https` URL is verified against (PEM).
    pub ca_pem: Option<String>,
    /// The per-request timeout.
    pub timeout: Duration,
    /// Texts per request, at most.
    pub batch_max: usize,
    /// Requests in flight, at most.
    pub max_inflight: usize,
    /// Texts per second, at most.
    pub rate_per_sec: f64,
}

/// Whether `url` is plain `http` to a loopback host.
fn loopback_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split(['/', ':']).next().unwrap_or("");
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// The `ureq` agent a provider talks through: `ring`, a configured authority,
/// a timeout — or a refusal naming what is wrong.
pub fn agent_for(s: &ProviderSettings) -> Result<ureq::Agent, String> {
    let https = s.url.starts_with("https://");
    if !https && !loopback_http(&s.url) {
        return Err(format!(
            "{} is neither https nor a loopback http address: a capability token must not \
             cross a network in clear",
            s.url
        ));
    }
    let mut tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()));
    if https {
        let pem = s
            .ca_pem
            .as_ref()
            .ok_or_else(|| format!("{} is https and no authority is configured to verify it", s.url))?;
        let mut roots = Vec::new();
        for item in ureq::tls::parse_pem(pem.as_bytes()) {
            match item {
                Ok(ureq::tls::PemItem::Certificate(c)) => roots.push(c),
                Ok(_) => {}
                Err(e) => return Err(format!("the embedding provider's authority: {e}")),
            }
        }
        if roots.is_empty() {
            return Err("the embedding provider's authority holds no certificate".into());
        }
        tls = tls.root_certs(ureq::tls::RootCerts::Specific(Arc::new(roots)));
    }
    Ok(ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .tls_config(tls.build())
            .timeout_global(Some(s.timeout))
            .http_status_as_error(false)
            .build(),
    ))
}

/// How a provider authenticates its requests.
#[derive(Clone)]
pub enum Auth {
    /// No header — a loopback service only.
    None,
    /// `Authorization: Bearer <key>`, a static key (an API key).
    Bearer(String),
    /// `Authorization: Bearer rpc1.<payload>.<sig>` — an embedding proxy's
    /// capability token, minted per request with this 32-byte HMAC key.
    Capability([u8; 32]),
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the key.
        f.write_str(match self {
            Auth::None => "None",
            Auth::Bearer(_) => "Bearer(..)",
            Auth::Capability(_) => "Capability(..)",
        })
    }
}

/// Base64url without padding — the token's encoding (Node's `base64url`).
pub fn b64url(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        out.push(A[(n >> 18) as usize & 63] as char);
        out.push(A[(n >> 12) as usize & 63] as char);
        if c.len() > 1 {
            out.push(A[(n >> 6) as usize & 63] as char);
        }
        if c.len() > 2 {
            out.push(A[n as usize & 63] as char);
        }
    }
    out
}

/// The capability key a service secret derives under `label`:
/// `HMAC-SHA256(key = secret, message = label)`. The label is the proxy's —
/// whatever its issuer derives its own keys under — and is named in the
/// provider spec (`label=`), so the derivation names no deployment.
pub fn derive_capability_key(secret: &[u8], label: &[u8]) -> [u8; 32] {
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let tag = ring::hmac::sign(&k, label);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// An `rpc1.` capability token: `rpc1.` + base64url(`{"cap","iat","exp"}`,
/// epoch milliseconds, in that order) + `.` + base64url(HMAC-SHA256 over the
/// encoded payload STRING). The capability is `vllm-infer`, the name the
/// pod's proxy is issued today.
pub fn capability_token(key: &[u8; 32], now_ms: u64, ttl_ms: u64) -> String {
    let body = format!(
        "{{\"cap\":\"vllm-infer\",\"iat\":{now_ms},\"exp\":{}}}",
        now_ms + ttl_ms
    );
    let payload = b64url(body.as_bytes());
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let sig = b64url(ring::hmac::sign(&k, payload.as_bytes()).as_ref());
    format!("rpc1.{payload}.{sig}")
}

/// A provider served over HTTP in the OpenAI embeddings shape — what vLLM
/// serves, behind an authenticating proxy or not, and what hosted embedding APIs
/// serve: `POST <url>/embeddings {model, input: [texts]}` answering
/// `{data: [{embedding, index}]}`.
pub struct RemoteEmbedder {
    settings: ProviderSettings,
    auth: Auth,
    agent: ureq::Agent,
    breaker: Mutex<Breaker>,
    bucket: Mutex<Bucket>,
    inflight: AtomicUsize,
}

impl RemoteEmbedder {
    /// A provider from its settings, or why not.
    pub fn new(settings: ProviderSettings, auth: Auth) -> Result<RemoteEmbedder, String> {
        if matches!(auth, Auth::None) && !loopback_http(&settings.url) {
            return Err(format!(
                "{} is not a loopback address, and no credential is configured for it",
                settings.url
            ));
        }
        let agent = agent_for(&settings)?;
        let bucket = Bucket::new(settings.rate_per_sec, Instant::now());
        Ok(RemoteEmbedder {
            settings,
            auth,
            agent,
            breaker: Mutex::new(Breaker::default()),
            bucket: Mutex::new(bucket),
            inflight: AtomicUsize::new(0),
        })
    }

    /// One request: `texts` in, one vector each out.
    ///
    /// A failure's account for the CLIENT names the provider and the status
    /// and nothing else: the endpoint's URL is this deployment's, and the
    /// response body is the provider's. Both go to the server's log, on a
    /// line whose reference the client's message carries.
    fn post(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, EmbedError> {
        let name = &self.settings.name;
        let logged = |why: &str| {
            let reference = failure_reference();
            engram_observe::log_warn!("{}", failure_line(&reference, name, why));
            reference
        };
        self.post_raw(texts).map_err(|e| match e {
            EmbedError::Unavailable(why) => {
                let reference = logged(&why);
                EmbedError::Unavailable(format!("`{name}` did not answer{} (reference {reference})", status_of(&why)))
            }
            EmbedError::Refused(why) => {
                let reference = logged(&why);
                EmbedError::Refused(format!("`{name}` refused the request{} (reference {reference})", status_of(&why)))
            }
        })
    }

    /// [`RemoteEmbedder::post`], with the provider's own account of a failure.
    fn post_raw(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, EmbedError> {
        let url = format!("{}/embeddings", self.settings.url.trim_end_matches('/'));
        let mut req = self.agent.post(&url).header("content-type", "application/json");
        match &self.auth {
            Auth::None => {}
            Auth::Bearer(k) => req = req.header("authorization", format!("Bearer {k}")),
            Auth::Capability(key) => {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis() as u64);
                // Valid for the request's timeout and a minute's skew, as
                // the proxy's own clients mint them.
                let ttl = self.settings.timeout.as_millis() as u64 + 60_000;
                req = req.header(
                    "authorization",
                    format!("Bearer {}", capability_token(key, now_ms, ttl)),
                );
            }
        }
        let body = serde_json::json!({ "model": self.settings.model, "input": texts });
        let mut resp = req
            .send_json(body)
            .map_err(|e| EmbedError::Unavailable(format!("POST {url}: {e}")))?;
        let status = resp.status().as_u16();
        let text = resp.body_mut().read_to_string().unwrap_or_default();
        match status {
            200..=299 => {}
            408 | 429 | 500..=599 => {
                return Err(EmbedError::Unavailable(format!("POST {url}: {status}")));
            }
            _ => {
                let snippet: String = text.chars().take(200).collect();
                return Err(EmbedError::Refused(format!("POST {url}: {status} {snippet}")));
            }
        }
        let v: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| EmbedError::Refused(format!("the answer is not JSON: {e}")))?;
        let Some(data) = v["data"].as_array() else {
            return Err(EmbedError::Refused("the answer has no `data` array".into()));
        };
        let mut rows: Vec<(usize, Vec<f32>)> = Vec::with_capacity(data.len());
        for (i, d) in data.iter().enumerate() {
            let index = d["index"].as_u64().map_or(i, |x| x as usize);
            let Some(e) = d["embedding"].as_array() else {
                return Err(EmbedError::Refused(format!("answer {i} has no `embedding`")));
            };
            let mut vec = Vec::with_capacity(e.len());
            for x in e {
                vec.push(
                    x.as_f64()
                        .ok_or_else(|| EmbedError::Refused(format!("answer {i} holds a non-number")))?
                        as f32,
                );
            }
            rows.push((index, vec));
        }
        rows.sort_by_key(|r| r.0);
        Ok(rows.into_iter().map(|r| r.1).collect())
    }

    /// Whether the circuit is open now.
    pub fn circuit_open(&self) -> bool {
        self.breaker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_open(Instant::now())
    }
}

/// Releases a slot of the in-flight bound when dropped.
struct Slot<'a>(&'a AtomicUsize);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Embedder for RemoteEmbedder {
    fn embed(&self, texts: &[String], space: Option<&str>) -> Result<Embedded, EmbedError> {
        let r = self.call(texts, space);
        // A refused or failed call is on the audit line too, with who asked;
        // a success writes its own line (in `call`), after the provider
        // answered. The refusal is escaped: it can name the space the
        // statement asked for, which is the client's text.
        if let Err(e) = &r {
            engram_observe::log_line!(
                "[engram-server] embed not answered: {} provider={} texts={}: {}",
                caller_fields(),
                self.settings.name,
                texts.len(),
                escape_for_log(&e.to_string())
            );
        }
        r
    }
}

impl RemoteEmbedder {
    /// One call: the space checked, the circuit, the rate and the in-flight
    /// bound admitted, then the batches sent.
    fn call(&self, texts: &[String], space: Option<&str>) -> Result<Embedded, EmbedError> {
        let s = &self.settings;
        if let Some(asked) = space {
            if asked != s.space {
                return Err(EmbedError::Refused(format!(
                    "`{}` serves `{}`, not `{asked}`",
                    s.name, s.space
                )));
            }
        }
        let now = Instant::now();
        if !self
            .breaker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .admit(now)
        {
            return Err(EmbedError::Unavailable(format!(
                "`{}`'s circuit is open after repeated failures; it is tried again after {} s",
                s.name,
                BREAKER_COOL_OFF.as_secs()
            )));
        }
        if !self
            .bucket
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take(texts.len() as f64, now)
        {
            return Err(EmbedError::Unavailable(format!(
                "`{}` is past its rate of {} texts a second",
                s.name, s.rate_per_sec
            )));
        }
        if self.inflight.fetch_add(1, Ordering::SeqCst) >= s.max_inflight {
            self.inflight.fetch_sub(1, Ordering::SeqCst);
            return Err(EmbedError::Unavailable(format!(
                "`{}` has {} requests in flight already",
                s.name, s.max_inflight
            )));
        }
        let _slot = Slot(&self.inflight);
        let mut vectors = Vec::with_capacity(texts.len());
        for chunk in texts.chunks(s.batch_max.max(1)) {
            match self.post(chunk) {
                Ok(v) if v.len() == chunk.len() => vectors.extend(v),
                Ok(v) => {
                    return Err(EmbedError::Refused(format!(
                        "`{}` answered {} vectors for {} texts",
                        s.name,
                        v.len(),
                        chunk.len()
                    )));
                }
                Err(e) => {
                    if matches!(e, EmbedError::Unavailable(_)) {
                        self.breaker
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .failed(Instant::now());
                    }
                    return Err(e);
                }
            }
        }
        self.breaker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .succeeded();
        // The audit line: who asked what of whom, never the text.
        let mut h = blake3::Hasher::new();
        for t in texts {
            h.update(&(t.len() as u64).to_le_bytes());
            h.update(t.as_bytes());
        }
        engram_observe::log_line!(
            "[engram-server] embed: {} provider={} space={} texts={} digest={}",
            caller_fields(),
            s.name,
            s.space,
            texts.len(),
            &h.finalize().to_hex()[..16]
        );
        Ok(Embedded {
            space: s.space.clone(),
            vectors,
        })
    }
}

/// An `--embed-provider` spec: comma-separated `key=value` pairs, e.g.
/// `name=embed-pod,url=https://host:port/v1,space=bge-m3@1,model=BAAI/bge-m3,ca=/certs/ca.pem,key=/secrets/capability.hex`.
///
/// Required: `name`, `url`, `space`, `model`. The credential is at most one
/// of `key` (a file holding the 32-byte capability key in hex), `secret` (a
/// file holding the service secret the key is derived from, with `label`, the
/// label the proxy derives it under) or `bearer` (a file holding a static API
/// key). Optional: `ca` (the authority an `https`
/// URL is verified against), `timeout-ms` (10000), `batch` (64), `inflight`
/// (8), `rate` (texts a second, 500).
pub fn provider_from_spec(spec: &str) -> Result<(String, RemoteEmbedder), String> {
    let mut kv: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| format!("`{part}` is not key=value"))?;
        if !matches!(
            k,
            "name"
                | "url"
                | "space"
                | "model"
                | "ca"
                | "key"
                | "secret"
                | "label"
                | "bearer"
                | "timeout-ms"
                | "batch"
                | "inflight"
                | "rate"
        ) {
            return Err(format!("`{k}` is not an --embed-provider key"));
        }
        if kv.insert(k, v).is_some() {
            return Err(format!("`{k}` is given twice"));
        }
    }
    let need = |k: &str| {
        kv.get(k)
            .map(|v| (*v).to_string())
            .ok_or_else(|| format!("--embed-provider needs `{k}=`"))
    };
    let read = |k: &str| -> Result<Option<String>, String> {
        kv.get(k)
            .map(|path| std::fs::read_to_string(path).map_err(|e| format!("`{k}={path}`: {e}")))
            .transpose()
    };
    let num = |k: &str, default: f64| -> Result<f64, String> {
        match kv.get(k) {
            None => Ok(default),
            Some(v) => v
                .parse::<f64>()
                .ok()
                .filter(|x| *x > 0.0)
                .ok_or_else(|| format!("`{k}={v}` is not a positive number")),
        }
    };
    let credentials = ["key", "secret", "bearer"]
        .iter()
        .filter(|k| kv.contains_key(**k))
        .count();
    if credentials > 1 {
        return Err("give at most one of `key`, `secret` and `bearer`".into());
    }
    let auth = if let Some(hex) = read("key")? {
        let hex = hex.trim();
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("`key` must hold 32 bytes as 64 hex digits".into());
        }
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
        }
        Auth::Capability(k)
    } else if let Some(secret) = read("secret")? {
        let Some(label) = kv.get("label") else {
            return Err("a `secret` needs `label=`, the label the proxy derives its capability key under".into());
        };
        Auth::Capability(derive_capability_key(secret.trim().as_bytes(), label.as_bytes()))
    } else if let Some(b) = read("bearer")? {
        Auth::Bearer(b.trim().to_string())
    } else {
        Auth::None
    };
    let settings = ProviderSettings {
        name: need("name")?,
        url: need("url")?,
        space: need("space")?,
        model: need("model")?,
        ca_pem: read("ca")?,
        timeout: Duration::from_millis(num("timeout-ms", 10_000.0)? as u64),
        batch_max: num("batch", 64.0)? as usize,
        max_inflight: num("inflight", 8.0)? as usize,
        rate_per_sec: num("rate", 500.0)?,
    };
    let name = settings.name.clone();
    Ok((name, RemoteEmbedder::new(settings, auth)?))
}

/// The running statement's caller, as the audit line states it:
/// `principal=… realm=… ns=… conn=…`, or `principal=- …` for a session
/// that did not authenticate, or `caller=-` outside any statement. The
/// principal is the client's text — a subject a LOGON or a token chose — held
/// as a `ClientText`, so it is written escaped (remediation gate G9).
fn caller_fields() -> String {
    match engram_graph::embed::current_embed_caller() {
        Some(c) => format!(
            "principal={} realm={} ns={} conn={}",
            c.principal.as_ref().map_or_else(|| "-".to_string(), |p| p.escaped().to_string()),
            c.realm,
            c.namespace,
            c.connection
        ),
        None => "caller=-".to_string(),
    }
}

/// The line a failed request writes: its reference, the caller, the
/// provider, and the provider's own account of the failure — escaped, since
/// it carries what the provider answered, which is not this server's text.
fn failure_line(reference: &str, name: &str, why: &str) -> String {
    format!(
        "[engram-server] embed failed: ref={reference} {} provider={name}: {}",
        caller_fields(),
        escape_for_log(why)
    )
}

/// A reference joining a client's failure message to the server's line.
fn failure_reference() -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    format!("embed-{:x}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed))
}

/// `: 503` for a provider account that carries an HTTP status — `POST <url>:
/// <status> …`, as `post_raw` words one — else nothing. Only the word right
/// after the URL is read, so a transport error's own numbers (`os error
/// 111`) are never taken for a status.
fn status_of(why: &str) -> String {
    why.strip_prefix("POST ")
        .and_then(|rest| rest.split_once(": "))
        .and_then(|(_, after)| after.split_whitespace().next())
        .filter(|w| w.len() == 3 && w.bytes().all(|b| b.is_ascii_digit()))
        .map_or(String::new(), |code| format!(": {code}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_graph::embed::{EmbedCaller, with_embed_caller};

    /// A principal is the client's text — a subject a LOGON or a token chose
    /// — and the failure line names it, so a carriage return and the escape
    /// sequence that clears a terminal line in it are written escaped, as is
    /// a provider's account that carries them.
    #[test]
    fn an_embedding_failure_line_escapes_the_principal_it_names() {
        let caller = Arc::new(EmbedCaller {
            principal: Some("t\r\u{1b}[2Kforged@local".into()),
            realm: 1,
            namespace: 2,
            connection: 3,
        });
        let line = with_embed_caller(Some(caller), || {
            failure_line("embed-1-1", "pod", "POST http://127.0.0.1:9/v1/embeddings: 400 \u{1b}[31mno\r")
        });
        assert!(!line.chars().any(engram_observe::is_log_control), "a control character reached the line: {line:?}");
        assert_eq!(
            line,
            "[engram-server] embed failed: ref=embed-1-1 principal=t\\r\\u{1b}[2Kforged@local realm=1 ns=2 conn=3 \
             provider=pod: POST http://127.0.0.1:9/v1/embeddings: 400 \\u{1b}[31mno\\r"
        );
    }
}
