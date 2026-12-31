//! Embedding services over the network — the remediation plan's D6, the half
//! the engine cannot have. The engine calls an
//! [`engram_graph::embed::Embedder`] by name (`ai.text.embed(text, provider,
//! {space})`); this module builds one from its specification
//! ([`provider_from_spec`]): the server's from its command line, an embedded
//! database's from the options its program opens it with. There is one way,
//! and what it refuses it refuses to both.
//!
//! # Resilience, because the provider is a remote service
//!
//! * **A circuit breaker.** After [`BREAKER_FAILURES`] consecutive failures
//!   the provider is not called for [`BREAKER_COOL_OFF`]; then one trial call
//!   decides. While it is open every call answers `Unavailable` at once — the
//!   application falls back to lexical retrieval instead of queueing behind a
//!   dead pod.
//! * **A timeout** on every request (`timeout-ms`). A statement waits for its
//!   provider on the thread that runs it; one told to stop sends no further
//!   request.
//! * **Bounded concurrency** — at most `max_inflight` requests at once; past
//!   that a call is `Unavailable`, not queued.
//! * **A rate limit** — a token bucket of `rate_per_sec` texts per second. A
//!   list longer than that is refused until the bucket was left alone for as
//!   long as the rate takes for it, and is let through whole then.
//! * **Batching** — at most `batch_max` texts per request.
//!
//! The circuit, the rate and the place among those in flight are asked ONCE
//! for a list, before its first request: one that was let through is refused by
//! none of them half way.
//!
//! # Audit
//!
//! Every call is logged with the provider, the space, how many texts and a
//! BLAKE3 digest of them — never the text itself. Nor is what a provider
//! answered to a request it failed: that may repeat what it was sent, so the
//! log says the status, the host and how long the answer was.
//!
//! # Transport
//!
//! `ureq` over `rustls` with `ring`, built as the security milestone's
//! OpenBao client builds its agent: `https` verified against an authority
//! that is CONFIGURED (`ca`), or plain `http` to a loopback address only.
//! Nothing else is accepted, so a capability token never crosses a network in
//! clear. No redirect is followed: the texts go to the service that was named,
//! and no other's answer is taken for its. A proxy the environment names
//! carries what is `https`, sealed to the service; what is asked on this
//! machine goes by none, for it would leave the machine in clear.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_graph::embed::{EmbedError, Embedded, Embedder};
use engram_observe::{NoAddress, address_of, escape_for_log, send_to};
use zeroize::Zeroizing;

use crate::embed_answer::{self, Unread};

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

    /// The trial call ended and says nothing of the provider: it was held back
    /// before it was sent, or refused. The next call is the trial then.
    pub fn undecided(&mut self) {
        self.trial = false;
    }

    /// Whether the circuit is open (calls refused without trying).
    pub fn is_open(&self, now: Instant) -> bool {
        self.open_until.is_some_and(|t| now < t)
    }
}

/// The most texts a request may be given: with [`MAX_DIMENSION`], what bounds
/// how much an answer may hold.
///
/// [`MAX_DIMENSION`]: engram_graph::embed::MAX_DIMENSION
const MOST_OF_A_BATCH: u32 = 2048;

/// A token bucket: `rate` tokens a second, holding at most `rate`, or as many
/// as it is asked for at once where that is more.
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

/// The `ureq` agent a provider talks through: `ring`, a configured authority,
/// a timeout — or a refusal naming what is wrong.
pub fn agent_for(s: &ProviderSettings) -> Result<ureq::Agent, String> {
    let at = address_of(&s.url).map_err(|why| format!("the `url` of `{}` is {why}", s.name))?;
    let mut tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()));
    if at.is_https() {
        let pem = s
            .ca_pem
            .as_ref()
            .ok_or_else(|| format!("`{}` is https and no authority is configured to verify it", at.host()))?;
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
    let mut config = ureq::Agent::config_builder()
        .tls_config(tls.build())
        .timeout_global(Some(s.timeout))
        .http_status_as_error(false)
        // None is followed: the answer that asks for it is refused.
        .max_redirects(0);
    // Unless told, the client takes the environment's (`ALL_PROXY` and such).
    if at.is_this_machine() {
        config = config.proxy(None);
    }
    Ok(ureq::Agent::new_with_config(config.build()))
}

/// How a provider authenticates its requests.
#[derive(Clone)]
pub enum Auth {
    /// No header — a loopback service only.
    None,
    /// `Authorization: Bearer <key>`, a static key (an API key).
    Bearer(Zeroizing<String>),
    /// `Authorization: Bearer rpc1.<payload>.<sig>` — an embedding proxy's
    /// capability token, minted per request with this 32-byte HMAC key.
    Capability(Zeroizing<[u8; 32]>),
}

/// A provider's credential, handed over by a program instead of named as a
/// file: overwritten as it is let go of, and in no `Debug`, no error and no
/// log line.
pub struct ProviderKey(Handed);

enum Handed {
    Bearer(Zeroizing<String>),
    Capability(Zeroizing<String>),
    Secret(Zeroizing<String>),
}

impl ProviderKey {
    /// A static API key: what a `bearer` file holds.
    pub fn bearer(key: impl Into<String>) -> ProviderKey {
        ProviderKey(Handed::Bearer(Zeroizing::new(key.into())))
    }

    /// A capability key, 32 bytes as 64 hex digits: what a `key` file holds.
    pub fn capability(hex: impl Into<String>) -> ProviderKey {
        ProviderKey(Handed::Capability(Zeroizing::new(hex.into())))
    }

    /// The service secret a capability key is derived from, under the
    /// specification's `label`: what a `secret` file holds.
    pub fn secret(secret: impl Into<String>) -> ProviderKey {
        ProviderKey(Handed::Secret(Zeroizing::new(secret.into())))
    }
}

impl std::fmt::Debug for ProviderKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the key.
        f.write_str(match self.0 {
            Handed::Bearer(_) => "ProviderKey::bearer(..)",
            Handed::Capability(_) => "ProviderKey::capability(..)",
            Handed::Secret(_) => "ProviderKey::secret(..)",
        })
    }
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

/// Why one request gave no vectors.
struct Failed {
    /// Whether another may: the service is down, slow or shedding load.
    may_pass: bool,
    /// The status it was answered with, if it was.
    status: Option<u16>,
    /// The provider's part of what the client is told.
    told: &'static str,
    /// For the log: which host, and what came of it.
    why: String,
}

/// The host of `url`, with its port: no user, no path, no query.
fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or("");
    authority.rsplit_once('@').map_or(authority, |(_, host)| host)
}

/// Whether a request failed since nobody listens where it was to go: it was
/// not sent.
fn nobody_listens(e: &ureq::Error) -> bool {
    matches!(e, ureq::Error::Io(e) if e.kind() == std::io::ErrorKind::ConnectionRefused)
}

/// The host a `Location` points to, where it is an address that names one.
/// Whatever else stands there is the service's text, and may repeat what it was
/// sent.
fn elsewhere(location: &str) -> Option<&str> {
    let (scheme, _) = location.split_once("://")?;
    let host = host_of(location);
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']');
    (matches!(scheme, "http" | "https") && (1..=255).contains(&host.len()) && host.bytes().all(plain)).then_some(host)
}

impl RemoteEmbedder {
    /// A provider from its settings, or why not.
    pub fn new(settings: ProviderSettings, auth: Auth) -> Result<RemoteEmbedder, String> {
        // `http` is taken to this machine alone: what is not taken for being
        // in clear, and what is https, is another's or is to prove itself.
        let in_clear_here = address_of(&settings.url).map(|at| !at.is_https());
        if matches!(auth, Auth::None) && matches!(in_clear_here, Ok(false) | Err(NoAddress::Clear)) {
            return Err(format!(
                "`{}` is not a loopback address, and no credential is configured for it",
                host_of(&settings.url)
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

    /// The host the texts go to, with its port.
    pub fn host(&self) -> &str {
        host_of(&self.settings.url)
    }

    /// One request: `texts` in, one vector each out.
    ///
    /// A failure's account for the CLIENT names the provider and the status
    /// and nothing else: the endpoint's address is this deployment's, and what
    /// it answered is the provider's. The log names the host too, on a line
    /// whose reference the client's message carries; what was answered is
    /// nowhere but for its length.
    fn post(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, EmbedError> {
        let name = &self.settings.name;
        self.post_raw(texts).map_err(|f| {
            let reference = failure_reference();
            engram_observe::log_warn!("{}", failure_line(&reference, name, &f.why));
            let status = f.status.map_or(String::new(), |s| format!(": {s}"));
            let said = format!("`{name}` {}{status} (reference {reference})", f.told);
            if f.may_pass { EmbedError::Unavailable(said) } else { EmbedError::Refused(said) }
        })
    }

    /// [`RemoteEmbedder::post`], with what the log says of a failure.
    fn post_raw(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, Failed> {
        let url = format!("{}/embeddings", self.settings.url.trim_end_matches('/'));
        let host = self.host();
        let down = |status: Option<u16>, why: String| Failed {
            may_pass: true,
            status,
            told: "did not answer",
            why: format!("{host}: {why}"),
        };
        let refused = |status: Option<u16>, why: String| Failed {
            may_pass: false,
            status,
            told: "refused the request",
            why: format!("{host}: {why}"),
        };
        // An answer that is none: of a status that says it is one.
        let wrong = |why: String| Failed {
            may_pass: false,
            status: None,
            told: "answered with something else than vectors",
            why: format!("{host}: {why}"),
        };
        let body = serde_json::json!({ "model": self.settings.model, "input": texts });
        let sent = send_to(&url, nobody_listens, |to, host| {
            let mut req = self.agent.post(to).header("content-type", "application/json");
            if let Some(host) = host {
                req = req.header("host", host);
            }
            match &self.auth {
                Auth::None => {}
                Auth::Bearer(k) => req = req.header("authorization", format!("Bearer {}", k.as_str())),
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
            req.send_json(&body)
        });
        let mut resp = sent.map_err(|e| down(None, e.to_string()))?;
        let status = resp.status().as_u16();
        let to = resp.headers().get("location").and_then(|to| to.to_str().ok()).map(str::to_string);
        // Room for as many vectors as were asked for, of the most coordinates
        // each: past the client's own bound an answer to a large batch would
        // be taken for one that broke off.
        let most = texts.len().saturating_mul(engram_graph::embed::MAX_DIMENSION * 32).max(10 << 20);
        // It bounds how much is read, and not what is held of it.
        let answer = resp.body_mut().with_config().limit(most as u64).reader();
        if !(200..=299).contains(&status) {
            let long = embed_answer::length_of(answer);
            return Err(match status {
                300..=399 => Failed {
                    told: "answered with a redirect, and none is followed",
                    ..refused(
                        Some(status),
                        match to.as_deref().and_then(elsewhere) {
                            Some(there) => format!("{status}, a redirect to {there}, not followed"),
                            None => format!("{status}, a redirect, not followed"),
                        },
                    )
                },
                408 | 429 | 500..=599 => down(Some(status), format!("{status}, {long}")),
                _ => refused(Some(status), format!("{status}, {long}")),
            });
        }
        let mut rows = embed_answer::read(answer, texts.len()).map_err(|e| match e {
            Unread::BrokeOff(why) => down(Some(status), format!("{status}, and its answer broke off: {why}")),
            Unread::Another(why) => wrong(format!("its answer is {why}")),
        })?;
        rows.sort_by_key(|r| r.0);
        // Each text's own vector: a number twice, or past the last, says that
        // another text's would be taken for it.
        if rows.iter().enumerate().any(|(i, r)| r.0 != i) {
            return Err(wrong("its answers are not numbered 0, 1, 2 and so on, each once".into()));
        }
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

/// The one trial call of an open circuit: where it ends without saying whether
/// the provider is back, the next call is the trial. Left standing, the
/// circuit let nobody through again.
struct Trial<'a>(&'a Mutex<Breaker>, bool);

impl Drop for Trial<'_> {
    fn drop(&mut self) {
        if self.1 {
            self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).undecided();
        }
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
        let mut vectors = Vec::with_capacity(texts.len());
        self.embed_in_parts(texts, space, texts.len(), &mut |_, part| {
            vectors.extend(part.vectors);
            true
        })?;
        Ok(Embedded {
            space: self.settings.space.clone(),
            vectors,
        })
    }

    fn embed_in_parts(
        &self,
        texts: &[String],
        space: Option<&str>,
        first: usize,
        take: &mut dyn FnMut(usize, Embedded) -> bool,
    ) -> Result<(), EmbedError> {
        let r = self.call(texts, space, first, take, Instant::now());
        // A refused or failed call is on the audit line too, with who asked;
        // a success writes its own line (in `call`), after the provider
        // answered. The refusal is escaped: it can name the space the
        // statement asked for, which is the client's text.
        if let Err(e) = &r {
            log_not_answered(&self.settings.name, texts.len(), e);
        }
        r
    }

    fn space(&self) -> Option<String> {
        Some(self.settings.space.clone())
    }
}

/// The line of a call `provider` did not answer: who asked, how many texts,
/// and why.
pub(crate) fn log_not_answered(provider: &str, texts: usize, e: &EmbedError) {
    engram_observe::log_line!(
        "[engram-server] embed not answered: {} provider={} texts={texts}: {}",
        caller_fields(),
        escape_for_log(provider),
        escape_for_log(&e.to_string())
    );
}

/// The line of a call `provider` answered: who asked what of whom, never the
/// text.
pub(crate) fn log_answered(provider: &str, space: &str, texts: &[String]) {
    let mut h = blake3::Hasher::new();
    for t in texts {
        h.update(&(t.len() as u64).to_le_bytes());
        h.update(t.as_bytes());
    }
    engram_observe::log_line!(
        "[engram-server] embed: {} provider={} space={} texts={} digest={}",
        caller_fields(),
        escape_for_log(provider),
        escape_for_log(space),
        texts.len(),
        &h.finalize().to_hex()[..16]
    );
}

impl RemoteEmbedder {
    /// One call at `now`: the space checked, the circuit, the rate and the
    /// in-flight bound admitted once for all of `texts`, then the batches sent,
    /// the first of at most `first`, and each one's answer handed to `take`.
    fn call(
        &self,
        texts: &[String],
        space: Option<&str>,
        first: usize,
        take: &mut dyn FnMut(usize, Embedded) -> bool,
        now: Instant,
    ) -> Result<(), EmbedError> {
        let s = &self.settings;
        if let Some(asked) = space {
            if asked != s.space {
                return Err(EmbedError::Refused(format!(
                    "`{}` serves `{}`, not `{asked}`",
                    s.name, s.space
                )));
            }
        }
        let admitted = {
            let mut breaker = self.breaker.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            // Admitted while a trial stands, this call is the trial.
            breaker.admit(now).then_some(breaker.trial)
        };
        let _trial = Trial(&self.breaker, admitted == Some(true));
        if admitted.is_none() {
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
        let mut from = 0;
        while from < texts.len() {
            let most = if from == 0 { s.batch_max.min(first) } else { s.batch_max };
            let chunk = &texts[from..texts.len().min(from.saturating_add(most.max(1)))];
            // One ended meanwhile sends no more of its texts.
            if engram_graph::cancel_requested() {
                return Err(EmbedError::Unavailable(format!(
                    "the statement was ended while it asked `{}`",
                    s.name
                )));
            }
            let vectors = match self.post(chunk) {
                Ok(v) if v.len() == chunk.len() => v,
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
            };
            from += chunk.len();
            let space = s.space.clone();
            if !take(chunk.len(), Embedded { space, vectors }) {
                break;
            }
        }
        self.breaker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .succeeded();
        log_answered(&s.name, &s.space, &texts[..from]);
        Ok(())
    }
}


/// The files an `--embed-provider` spec names: its credential and its authority.
pub fn files_in_spec(spec: &str) -> Vec<std::path::PathBuf> {
    spec.split(',')
        .filter_map(|part| part.trim().split_once('='))
        .filter(|(k, _)| matches!(*k, "key" | "secret" | "bearer" | "ca"))
        .map(|(_, v)| std::path::PathBuf::from(v))
        .collect()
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
/// (8), each a whole number, and `rate` (texts a second, 500).
///
/// The files it names are read once, here, and are the server's own:
/// [`files_in_spec`].
pub fn provider_from_spec(spec: &str) -> Result<(String, RemoteEmbedder), String> {
    provider_from(spec, None)
}

/// [`provider_from_spec`], with the credential in `handed` where the
/// specification names no file for it.
pub fn provider_from(spec: &str, handed: Option<ProviderKey>) -> Result<(String, RemoteEmbedder), String> {
    let mut kv: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for (n, part) in spec.split(',').map(str::trim).enumerate().filter(|(_, p)| !p.is_empty()) {
        let (k, v) = part
            .split_once('=')
            // Not repeated: it may be what follows a comma in a credential.
            .ok_or("a part of an embedding provider's specification is not key=value")?;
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
            // Nor is this: a credential may hold a comma and, after it, a `=`.
            return Err(format!(
                "part {} of an embedding provider's specification has a key that is none of its own (name, url, space, \
                 model, ca, key, secret, label, bearer, timeout-ms, batch, inflight, rate)",
                n + 1
            ));
        }
        if kv.insert(k, v).is_some() {
            return Err(format!("`{k}` is given twice"));
        }
    }
    let need = |k: &str| {
        kv.get(k)
            .map(|v| (*v).to_string())
            .ok_or_else(|| format!("an embedding provider's specification needs `{k}=`"))
    };
    let read = |k: &str| -> Result<Option<Zeroizing<String>>, String> {
        kv.get(k)
            .map(|path| {
                std::fs::read_to_string(path)
                    .map(Zeroizing::new)
                    // Where a file was wanted the credential itself may stand.
                    .map_err(|e| match k {
                        "ca" => format!("`{k}={path}`: {e}"),
                        _ => format!("the file `{k}` names cannot be read: {e}"),
                    })
            })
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
    let whole = |k: &str, default: u32| -> Result<u32, String> {
        let Some(v) = kv.get(k) else { return Ok(default) };
        v.parse::<u32>().ok().filter(|n| *n > 0).ok_or_else(|| format!("`{k}` takes a whole number, at least 1"))
    };
    let credentials = ["key", "secret", "bearer"]
        .iter()
        .filter(|k| kv.contains_key(**k))
        .count();
    if credentials + usize::from(handed.is_some()) > 1 {
        return Err("give at most one of `key`, `secret` and `bearer`, as a file or handed over".into());
    }
    let credential = if let Some(ProviderKey(handed)) = handed {
        Some(handed)
    } else if let Some(hex) = read("key")? {
        Some(Handed::Capability(hex))
    } else if let Some(secret) = read("secret")? {
        Some(Handed::Secret(secret))
    } else {
        read("bearer")?.map(Handed::Bearer)
    };
    let auth = match credential {
        None => Auth::None,
        Some(Handed::Capability(hex)) => {
            let hex = hex.trim();
            if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("`key` must hold 32 bytes as 64 hex digits".into());
            }
            let mut k = Zeroizing::new([0u8; 32]);
            for (i, b) in k.iter_mut().enumerate() {
                *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| "`key` holds no hex digits")?;
            }
            Auth::Capability(k)
        }
        Some(Handed::Secret(secret)) => {
            let Some(label) = kv.get("label") else {
                return Err("a `secret` needs `label=`, the label the proxy derives its capability key under".into());
            };
            Auth::Capability(Zeroizing::new(derive_capability_key(secret.trim().as_bytes(), label.as_bytes())))
        }
        Some(Handed::Bearer(b)) => Auth::Bearer(Zeroizing::new(b.trim().to_string())),
    };
    let batch = whole("batch", 64)?;
    if batch > MOST_OF_A_BATCH {
        return Err(format!("`batch` is at most {MOST_OF_A_BATCH} texts a request"));
    }
    let settings = ProviderSettings {
        name: need("name")?,
        url: need("url")?,
        space: need("space")?,
        model: need("model")?,
        ca_pem: read("ca")?.map(|pem| pem.to_string()),
        timeout: Duration::from_millis(u64::from(whole("timeout-ms", 10_000)?)),
        batch_max: batch as usize,
        max_inflight: whole("inflight", 8)? as usize,
        rate_per_sec: num("rate", 500.0)?,
    };
    let name = settings.name.clone();
    if name.is_empty() || name.chars().any(engram_observe::is_log_control) {
        return Err("`name` is empty, or holds a character no log line may carry".into());
    }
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
/// provider, and what came of the request — escaped, since it carries the
/// host a provider points to, which is not this server's text.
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

#[cfg(test)]
mod parts_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use engram_graph::embed::{EmbedCaller, with_embed_caller};

    /// The trial of an open circuit that ends without an answer to the
    /// question whether the provider is back leaves the next call to ask it.
    #[test]
    fn a_trial_that_decides_nothing_leaves_the_next_call_to_be_one() {
        let began = Instant::now();
        let mut b = Breaker::default();
        for _ in 0..BREAKER_FAILURES {
            b.failed(began);
        }
        assert!(!b.admit(began), "the circuit is open");
        let later = began + BREAKER_COOL_OFF;
        assert!(b.admit(later) && !b.admit(later), "one trial, and one alone");
        drop(Trial(&Mutex::new(Breaker::default()), true));
        b.undecided();
        assert!(b.admit(later), "a trial that decided nothing closed the circuit to every later call");
        b.succeeded();
        assert!(b.admit(later) && b.admit(later));

        // And a provider's own: its trial is held back by its rate.
        let (_, p) = provider_from_spec("name=p,url=http://127.0.0.1:9/v1,space=s@1,model=m,rate=1").expect("a spec");
        let open = Breaker { failures: BREAKER_FAILURES, open_until: Some(began), trial: false };
        *p.breaker.lock().expect("the breaker") = open;
        let texts = ["a".to_string(), "b".to_string()];
        for _ in 0..2 {
            let e = p.embed(&texts, None).expect_err("past its rate").to_string();
            assert!(e.contains("past its rate"), "the circuit stayed closed to every later call: {e}");
        }
    }

    #[test]
    fn a_host_is_named_without_its_user_its_path_or_its_query() {
        for (url, host) in [
            ("https://embed.example:8443/v1", "embed.example:8443"),
            ("https://user:word@embed.example/v1", "embed.example"),
            ("https://embed.example?key=1", "embed.example"),
            ("/v2/embeddings", ""),
            ("http://[::1]:8000/v1", "[::1]:8000"),
        ] {
            assert_eq!(host_of(url), host, "{url}");
        }
    }

    #[test]
    fn a_url_that_names_a_user_is_refused_and_not_repeated() {
        for url in [
            "http://localhost:hunter2@embed.example/v1",
            "http://127.0.0.1@embed.example/v1",
            "https://someone:hunter2@embed.example/v1",
            "http://localhost\\@embed.example/v1",
        ] {
            for key in [None, Some(ProviderKey::bearer("a-key"))] {
                let e = provider_from(&format!("name=p,url={url},space=s@1,model=m"), key).err();
                let e = e.unwrap_or_else(|| panic!("{url}: a host behind a user's name was taken"));
                assert!(e.contains("a user or a password"), "a host behind a user's name was taken: {e}");
                assert!(!e.contains("hunter2"), "a password stood in a refusal: {e}");
            }
        }
        let e = provider_from_spec("name=p,url=http://127.0.0.1:9/a/@b,space=s@1,model=m").err();
        assert_eq!(e, None, "an @ in the path names nobody");
    }

    #[test]
    fn a_key_given_for_its_file_is_not_repeated() {
        for key in ["key", "secret", "bearer"] {
            let e = provider_from_spec(&format!("name=p,url=http://127.0.0.1:9/v1,space=s@1,model=m,{key}=hunter2"))
                .err()
                .expect("there is no such file");
            assert!(e.contains(&format!("`{key}`")), "{e}");
            assert!(!e.contains("hunter2"), "a key given for its file stood in the refusal: {e}");
        }
        let e = provider_from_spec("name=p,url=http://127.0.0.1:9/v1,space=s@1,model=m,bearer=a,hunter2").err();
        assert!(e.is_some_and(|e| !e.contains("hunter2")), "a key given for its file stood in the refusal");
        let e = provider_from_spec("name=a\rb,url=http://127.0.0.1:9/v1,space=s@1,model=m").err();
        assert!(e.is_some_and(|e| e.contains("`name`")), "a name that would break a log line was taken");
    }

    #[test]
    fn a_key_handed_over_is_in_no_debug_and_no_refusal() {
        let spec = "name=p,url=https://embed.example/v1,space=s@1,model=m";
        for key in [ProviderKey::bearer("hunter2"), ProviderKey::capability("hunter2"), ProviderKey::secret("hunter2")] {
            assert!(!format!("{key:?}").contains("hunter2"), "a key reached a Debug");
            let e = provider_from(spec, Some(key)).err().expect("no authority, or no key");
            assert!(!e.contains("hunter2"), "a key reached a refusal: {e}");
        }
        assert!(!format!("{:?}", Auth::Bearer(Zeroizing::new("hunter2".into()))).contains("hunter2"));
        let both = format!("{spec},bearer=/a/file");
        let e = provider_from(&both, Some(ProviderKey::bearer("hunter2"))).err().expect("two of them");
        assert!(e.contains("at most one of"), "{e}");
    }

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
