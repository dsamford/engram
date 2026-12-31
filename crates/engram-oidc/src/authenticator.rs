//! The OpenID Connect authenticator: a bearer token in, a [`Principal`] out.
//!
//! **Issuers are an allow-list.** A token's `iss` selects which configured
//! issuer verifies it and is then required to be exactly that issuer. An
//! issuer nobody configured is refused before any key is fetched for it, so
//! a token cannot point this server at a key set of its choosing.
//!
//! **Algorithms are an allow-list too** — RS256, ES256 and EdDSA by default —
//! and the key must be of the header's algorithm. `none` and the HMAC family
//! are never accepted: a shared-secret algorithm verified with a public key is
//! the classic confusion attack.
//!
//! **Keys are cached, and a refetch is rationed.** An unknown `kid` refetches
//! the key set at most once a minute, and a failed fetch keeps the previous
//! set, so a token with an invented `kid` cannot turn this server into a
//! request amplifier against its identity provider, and a flaky provider does
//! not log everyone out.
//!
//! **A provider that is down is asked once, not once per LOGON**
//! (remediation plan H11). A failed request records when it ended, and
//! the endpoint is not asked again for a second, doubling with each failure
//! in a row to a minute; one key-set fetch is out at a time, and an
//! introspection answer slower than [`SLOW_ANSWER`] counts as a failure, so
//! a provider that is slow rather than down is asked one call at a time too.
//! A LOGON that needs what the provider cannot give meanwhile — a key the
//! cache does not hold, an introspection answer — is refused at once as
//! [`AuthError::ProviderUnavailable`], a transient refusal that says what is
//! left of the backoff — or, for a key the cache lacks once its refetch has
//! been spent, of the minute — instead of each waiting out the request
//! timeout; a key the cache holds keeps verifying.
//! The request that finds the provider gone still waits its timeout out.
//!
//! **Few requests are out at once, across every provider.** A request
//! occupies the thread verifying the credential, and those threads also
//! verify passwords and certificates, which need no provider. So at most
//! [`OidcAuthenticator::with_requests_at_once`] requests — one by default —
//! are out together, to every issuer and both endpoints counted as one; a
//! LOGON that would need one more is refused at once as unavailable. Fewer
//! requests than threads leaves a thread for the credentials no provider is
//! needed for, however many issuers stop answering at once.
//!
//! **Revocation has a stated bound.** A verified token is honoured until it
//! expires, so its lifetime is how long revoking it takes — the session layer
//! refuses tokens longer-lived than a configured maximum. Where that is too
//! long, introspection (RFC 7662) asks the provider whether the token is still
//! active, at most once per configured interval per token; and
//! `REVOKE SESSIONS` refuses every session of a subject whose token was issued
//! before it, at the next statement.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use engram_authz::{AuthError, AuthMethod, Authenticator, Credentials, Principal, PrincipalParts};
use engram_key::Realm;
use engram_observe::{address_of, counted, send_to, sometimes};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::claims::{ClaimNames, StepUp};

/// Introspection (RFC 7662): ask the provider whether a token is active.
#[derive(Clone)]
pub struct Introspection {
    /// The endpoint.
    pub endpoint: String,
    /// The client id this server introspects as.
    pub client_id: String,
    /// Its secret.
    pub client_secret: Zeroizing<String>,
    /// How long an answer is trusted.
    pub cache: Duration,
}

impl std::fmt::Debug for Introspection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Introspection")
            .field("endpoint", &self.endpoint)
            .field("client_id", &self.client_id)
            .field("cache", &self.cache)
            .finish_non_exhaustive()
    }
}

/// One trusted issuer.
#[derive(Debug, Clone)]
pub struct IssuerSettings {
    /// The exact `iss`.
    pub issuer: String,
    /// Where its keys are; discovered from `/.well-known/openid-configuration`
    /// when `None`.
    pub jwks_uri: Option<String>,
    /// `aud` must include one of these.
    pub audiences: Vec<String>,
    /// Accepted signature algorithms.
    pub algorithms: Vec<Algorithm>,
    /// Which claims carry what.
    pub claims: ClaimNames,
    /// What counts as a step-up.
    pub step_up: StepUp,
    /// Clock skew tolerated on `exp` and `nbf`.
    pub leeway_secs: u64,
    /// Introspection, when the provider is to be asked.
    pub introspection: Option<Introspection>,
    /// Organisations whose tokens may carry the built-in SERVER roles —
    /// `server_admin`, `security_admin`, `key_admin`, `auditor` — by name.
    /// Empty by default: a tenant's organisation that was granted such a role
    /// key could otherwise make its own users administrators of the server.
    pub admin_orgs: std::collections::BTreeSet<String>,
    /// What this issuer's https endpoints are verified against: its own
    /// authorities, and the platform's roots if it says so — never another
    /// issuer's. `None` takes the [`Trust`] the authenticator is built with.
    pub trust: Option<Trust>,
}

impl IssuerSettings {
    /// An issuer with Zitadel's claims and the default algorithms.
    pub fn zitadel(issuer: impl Into<String>, audiences: Vec<String>) -> Self {
        IssuerSettings {
            issuer: issuer.into(),
            jwks_uri: None,
            audiences,
            algorithms: vec![Algorithm::RS256, Algorithm::ES256, Algorithm::EdDSA],
            claims: ClaimNames::default(),
            step_up: StepUp::zitadel(),
            leeway_secs: 30,
            introspection: None,
            admin_orgs: std::collections::BTreeSet::new(),
            trust: None,
        }
    }
}

/// How an issuer's certificates are verified: each issuer's own
/// ([`IssuerSettings::trust`]), or the authenticator's for an issuer that
/// names none. An issuer's endpoints are verified against its trust alone,
/// so one issuer's authority, or one issuer's taking the platform's roots,
/// vouches for no other issuer.
#[derive(Debug, Clone, Default)]
pub struct Trust {
    /// An authority, as PEM.
    pub ca_pem: Option<Vec<u8>>,
    /// The operating system's roots as well.
    pub system_roots: bool,
}

impl Trust {
    /// Whether it names any authority to verify against at all.
    fn names_any(&self) -> bool {
        self.system_roots || self.ca_pem.as_ref().is_some_and(|p| !p.is_empty())
    }
}

/// The organisation → realm binding the policy holds: `(issuer, org)`.
pub type OrgRealm = Arc<dyn Fn(&str, &str) -> Option<Realm> + Send + Sync>;

struct Keys {
    set: JwkSet,
    fetched: Instant,
}

struct Issuer {
    settings: IssuerSettings,
    /// Its own HTTP client, verifying its endpoints against its own trust.
    agent: ureq::Agent,
    jwks_uri: Mutex<Option<String>>,
    keys: RwLock<Option<Keys>>,
    last_forced: Mutex<Option<Instant>>,
    /// When the key set — and discovery, which a fetch starts with — may be
    /// asked for again.
    fetching: Mutex<Retry>,
    introspected: Mutex<BTreeMap<[u8; 32], (bool, Instant)>>,
    /// When introspection may be asked again.
    introspecting: Mutex<Retry>,
    /// The key set's last failure as the operator's log was told it, while it
    /// goes on (ledger L-1887).
    keys_failure: Mutex<Option<Failure>>,
    /// The introspection endpoint's, likewise.
    introspection_failure: Mutex<Option<Failure>>,
}

/// An endpoint's failure as the operator's log was last told it.
struct Failure {
    why: String,
    said_at: Instant,
}

/// Whether a failure `why` at `now` is told the operator's log, after `last`
/// (ledger L-1887): when it starts, when its reason changes, and once per
/// [`RETRY_MAX`] while it goes on, so a provider down for an hour is a line a
/// minute, not one per LOGON.
fn failure_said(last: Option<&Failure>, why: &str, now: Instant) -> bool {
    match last {
        None => true,
        Some(f) => f.why != why || now.saturating_duration_since(f.said_at) >= RETRY_MAX,
    }
}

/// How long an introspection answer may take before it counts as a failure:
/// a provider that answers every call, each one slowly, otherwise never
/// backs off, and its calls hold the threads verifying credentials one
/// after another. The answer itself is still used.
pub const SLOW_ANSWER: Duration = Duration::from_secs(2);

/// Requests to the identity providers out at once by default, across every
/// issuer and endpoint: below the two threads that verify credentials by
/// default, so one is always free for a password or a certificate.
pub const REQUESTS_AT_ONCE: usize = 1;

/// The first wait after a provider's endpoint failed.
pub const RETRY_FIRST: Duration = Duration::from_secs(1);
/// The longest: each failure in a row doubles the wait, up to this.
pub const RETRY_MAX: Duration = Duration::from_secs(60);

/// When an endpoint of an identity provider may be asked again. A failure
/// records when it happened, and nothing is asked before [`RETRY_FIRST`]
/// has passed, doubling with each failure in a row to [`RETRY_MAX`]; a
/// success clears it. Without it a failed fetch left no trace, so while the
/// provider was unreachable every LOGON naming it asked again and waited out
/// the request timeout.
#[derive(Default)]
struct Retry {
    failures: u32,
    not_before: Option<Instant>,
    /// The one attempt [`Retry::begin`] allows is out: no other starts
    /// until it is done.
    in_flight: bool,
}

impl Retry {
    /// Claim the one attempt allowed now, if it is: none is out, and no
    /// failure's backoff is running.
    fn begin(&mut self, now: Instant) -> bool {
        if self.in_flight || self.not_before.is_some_and(|t| now < t) {
            return false;
        }
        self.in_flight = true;
        true
    }

    /// For an endpoint asked a question per token: every call while it
    /// answers — they ask different questions, so one out answers no other
    /// — and, once it has failed, one at a time as [`Retry::begin`] allows.
    /// `Some(claimed)` when a call may go out: `claimed` when it is that one
    /// call, and not one let out while the endpoint answered.
    fn begin_call(&mut self, now: Instant) -> Option<bool> {
        if self.failures == 0 {
            return Some(false);
        }
        self.begin(now).then_some(true)
    }

    /// How an attempt went, ending at `now`. Only the attempt that claimed
    /// the one place frees it: a call let out while the endpoint answered,
    /// and still out when it first failed, would otherwise free the place of
    /// the call the backoff let out next, and two would be out at once.
    fn done(&mut self, claimed: bool, ok: bool, now: Instant) {
        if claimed {
            self.in_flight = false;
        }
        if ok {
            self.failures = 0;
            self.not_before = None;
            return;
        }
        self.failures = self.failures.saturating_add(1);
        let wait = RETRY_FIRST
            .saturating_mul(1u32 << (self.failures - 1).min(6))
            .min(RETRY_MAX);
        self.not_before = now.checked_add(wait);
    }

    /// What is left at `now` of a failure's backoff, if one is running.
    fn backoff_left(&self, now: Instant) -> Option<Duration> {
        self.not_before
            .and_then(|t| t.checked_duration_since(now))
            .filter(|left| !left.is_zero())
    }

    /// Whether what the endpoint would supply is unavailable now, rather
    /// than known not to exist: its last answer was a failure, or an attempt
    /// is out.
    fn unavailable(&self) -> bool {
        self.failures > 0 || self.in_flight
    }
}

/// An attempt let out by a [`Retry`], reported as a failure if it ends
/// without an answer: a panic in the middle of it must not leave the
/// endpoint marked busy for good.
struct Attempt<'a> {
    retry: &'a Mutex<Retry>,
    clock: &'a Clock,
    /// It holds the one place [`Retry::begin`] gives.
    claimed: bool,
    done: bool,
}

impl Attempt<'_> {
    fn finish(mut self, ok: bool) {
        self.done = true;
        let now = (self.clock)();
        self.retry.lock().unwrap_or_else(|e| e.into_inner()).done(self.claimed, ok, now);
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if !self.done {
            let now = (self.clock)();
            self.retry.lock().unwrap_or_else(|e| e.into_inner()).done(self.claimed, false, now);
        }
    }
}

/// Why no key verifies a token.
enum KeyMiss {
    /// The key set the provider last gave holds none for it.
    Unknown,
    /// The provider could not be asked for one.
    Unavailable {
        /// The soonest the ration lets the next fetch for a key the cached
        /// set lacks be made — a refetch an unknown `kid` forced, even one
        /// that failed, spends the minute — or when the set goes stale, if
        /// that is sooner. `None` while no forced refetch or no cached set
        /// stands in the way; the backoff may end later still.
        not_before: Option<Instant>,
    },
}

/// The clock key-set ages, backoffs and cached answers are read against.
pub type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// Verifies bearer tokens from the configured issuers.
pub struct OidcAuthenticator {
    issuers: Vec<Issuer>,
    orgs: OrgRealm,
    clock: Clock,
    /// Requests out now, to any provider.
    requests_out: AtomicUsize,
    /// The most that may be.
    requests_at_once: usize,
}

/// A place among the requests out at once, given back when it is dropped —
/// however the request ends.
struct Request<'a>(&'a AtomicUsize);

impl Drop for Request<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The shortest interval between two key-set fetches an unknown `kid` forces.
pub const FORCED_REFETCH: Duration = Duration::from_secs(60);
/// How long a key set is used before it is refetched regardless.
pub const KEYS_MAX_AGE: Duration = Duration::from_secs(3600);
/// Introspection answers cached, at most.
const INTROSPECTED_CAP: usize = 10_000;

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

/// `e` as the operator's log says it: a TLS refusal in words, anything else
/// as the client put it.
fn said(e: &ureq::Error) -> String {
    match tls_refusal(e) {
        Some(words) => format!("the TLS handshake was refused: {words}"),
        None => e.to_string(),
    }
}

fn agent(trust: &Trust) -> Result<ureq::Agent, String> {
    let mut tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()));
    let mut roots = Vec::new();
    if let Some(pem) = &trust.ca_pem {
        for item in ureq::tls::parse_pem(pem) {
            match item {
                Ok(ureq::tls::PemItem::Certificate(c)) => roots.push(c),
                Ok(_) => {}
                Err(e) => return Err(format!("the issuers' authority: {e}")),
            }
        }
    }
    if trust.system_roots {
        let found = rustls_native_certs::load_native_certs();
        for c in found.certs {
            roots.push(ureq::tls::Certificate::from_der(c.as_ref()).to_owned());
        }
    }
    // These roots and no others, even none: left unset, the client's default
    // is a bundled root store this build does not carry, and its first https
    // request panicked rather than refused.
    tls = tls.root_certs(ureq::tls::RootCerts::Specific(Arc::new(roots)));
    Ok(ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .tls_config(tls.build())
            .timeout_global(Some(Duration::from_secs(10)))
            .http_status_as_error(false)
            // None is followed: discovery and the key set answer 200 where
            // they are, and an introspection carries a token.
            .max_redirects(0)
            .build(),
    ))
}

/// `asks`, a request to `url`: by no proxy where that is this machine. Unless
/// told, the client takes the environment's (`ALL_PROXY` and such). It says it
/// is for `host`, where that isn't the address's own ([`send_to`]).
fn directly<B>(asks: ureq::RequestBuilder<B>, url: &str, host: Option<&str>) -> ureq::RequestBuilder<B> {
    let asks = match host {
        Some(host) => asks.header("host", host),
        None => asks,
    };
    match address_of(url) {
        Ok(at) if at.is_this_machine() => asks.config().proxy(None).build(),
        _ => asks,
    }
}

/// Whether a request failed since nobody listens where it was to go: it was
/// not sent.
fn nobody_listens(e: &ureq::Error) -> bool {
    matches!(e, ureq::Error::Io(e) if e.kind() == std::io::ErrorKind::ConnectionRefused)
}

impl OidcAuthenticator {
    /// An authenticator over `issuers`, resolving organisations through
    /// `orgs`. Each issuer's https endpoints are verified against its own
    /// [`IssuerSettings::trust`], or `trust` where it names none. Refused: an
    /// issuer or endpoint over plain http off loopback, one over https with
    /// no authority to verify it against, and an issuer longer than a
    /// token's principal may name ([`crate::claims::MAX_IDENTITY_BYTES`]).
    pub fn new(issuers: Vec<IssuerSettings>, trust: &Trust, orgs: OrgRealm) -> Result<Self, String> {
        let mut built = Vec::with_capacity(issuers.len());
        for i in issuers {
            let own = i.trust.as_ref().unwrap_or(trust);
            let urls = [
                ("an issuer", Some(i.issuer.as_str())),
                ("an issuer's jwks_uri", i.jwks_uri.as_deref()),
                ("an issuer's introspection endpoint", i.introspection.as_ref().map(|x| x.endpoint.as_str())),
            ];
            for (what, u) in urls.into_iter().filter_map(|(what, u)| u.map(|u| (what, u))) {
                let at = address_of(u).map_err(|why| format!("the address of {what} is {why}"))?;
                if at.is_https() && !own.names_any() {
                    return Err(format!(
                        "issuer {}: {u} is https, and nothing is trusted to verify it: name its ca, or set \
                         system_roots = true",
                        i.issuer
                    ));
                }
            }
            if i.issuer.len() > crate::claims::MAX_IDENTITY_BYTES {
                return Err(format!(
                    "an issuer is at most {} bytes, the longest name the security catalogue keeps, and this \
                     one is {}",
                    crate::claims::MAX_IDENTITY_BYTES,
                    i.issuer.len()
                ));
            }
            if i.audiences.is_empty() {
                return Err(format!("issuer {} names no audience: every token it signs would do", i.issuer));
            }
            if i.algorithms.iter().any(|a| matches!(a, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512)) {
                return Err("a shared-secret algorithm cannot verify a token from an identity provider".into());
            }
            built.push(Issuer {
                agent: agent(own)?,
                jwks_uri: Mutex::new(i.jwks_uri.clone()),
                settings: i,
                keys: RwLock::new(None),
                last_forced: Mutex::new(None),
                fetching: Mutex::new(Retry::default()),
                introspected: Mutex::new(BTreeMap::new()),
                introspecting: Mutex::new(Retry::default()),
                keys_failure: Mutex::new(None),
                introspection_failure: Mutex::new(None),
            });
        }
        Ok(OidcAuthenticator {
            issuers: built,
            orgs,
            clock: Arc::new(Instant::now),
            requests_out: AtomicUsize::new(0),
            requests_at_once: REQUESTS_AT_ONCE,
        })
    }

    /// Let at most `n` requests to the identity providers be out at once,
    /// across every issuer and both endpoints — at least one;
    /// [`REQUESTS_AT_ONCE`] by default. Set it below the number of threads
    /// that verify credentials, so a provider that stops answering cannot
    /// hold every one of them: the credentials that need no provider are
    /// verified on the rest.
    pub fn with_requests_at_once(mut self, n: usize) -> Self {
        self.requests_at_once = n.max(1);
        self
    }

    /// A place for one more request to a provider, if there is one — and,
    /// when there is none, the refusal counted.
    fn request(&self) -> Option<Request<'_>> {
        let taken = self
            .requests_out
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < self.requests_at_once).then_some(n + 1));
        if taken.is_err() {
            sometimes!("oidc.a provider request was not made while the most at once were out", true);
            counted!("oidc.provider requests not made while the most at once were out");
            return None;
        }
        Some(Request(&self.requests_out))
    }

    /// Read ages and backoffs against `clock` instead of the system's — for
    /// tests, which move it rather than wait.
    #[doc(hidden)]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    fn now(&self) -> Instant {
        (self.clock)()
    }

    /// When a LOGON refused because the endpoint `retry` rations could not
    /// be asked may try again, in ms: the later of what is left of its
    /// backoff and the wait for `not_before` — the next fetch a key it lacks
    /// waits for, once a refetch an unknown `kid` forced has spent the
    /// minute. With neither running — the one attempt allowed is out, or as
    /// many requests as may be at once are — [`RETRY_FIRST`]: how long the
    /// request out will take is not known, and a retry refused again costs
    /// nothing but its round trip. Rounded up, so a client that waits it out
    /// is not early.
    fn retry_after_ms(&self, retry: &Mutex<Retry>, not_before: Option<Instant>) -> u64 {
        let now = self.now();
        let backoff = retry.lock().unwrap_or_else(|e| e.into_inner()).backoff_left(now);
        let rationed = not_before
            .and_then(|t| t.checked_duration_since(now))
            .filter(|left| !left.is_zero());
        let left = backoff.max(rationed).unwrap_or(RETRY_FIRST);
        u64::try_from(left.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX)
    }

    /// `url`'s JSON, asked by `i`'s own client.
    fn get_json(i: &Issuer, url: &str) -> Result<Value, String> {
        let sent = send_to(url, nobody_listens, |to, host| directly(i.agent.get(to), to, host).call());
        let mut r = sent.map_err(|e| format!("{url}: {}", said(&e)))?;
        if r.status().is_redirection() {
            return Err(format!("{url}: {}, a redirect, and none is followed", r.status()));
        }
        if !r.status().is_success() {
            return Err(format!("{url}: {}", r.status()));
        }
        r.body_mut().read_json::<Value>().map_err(|e| format!("{url}: {e}"))
    }

    fn jwks_uri(&self, i: &Issuer) -> Result<String, String> {
        if let Some(u) = i.jwks_uri.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            return Ok(u);
        }
        let disc = Self::get_json(i, &format!(
            "{}/.well-known/openid-configuration",
            i.settings.issuer.trim_end_matches('/')
        ))?;
        if disc["issuer"].as_str() != Some(i.settings.issuer.as_str()) {
            return Err("the discovery document names another issuer".into());
        }
        let u = disc["jwks_uri"]
            .as_str()
            .ok_or("the discovery document names no jwks_uri")?
            .to_string();
        address_of(&u).map_err(|why| format!("the jwks_uri the discovery document names is {why}"))?;
        *i.jwks_uri.lock().unwrap_or_else(|e| e.into_inner()) = Some(u.clone());
        Ok(u)
    }

    fn fetch_keys(&self, i: &Issuer) -> Result<(), String> {
        let v = Self::get_json(i, &self.jwks_uri(i)?)?;
        let set: JwkSet = serde_json::from_value(v).map_err(|e| format!("the key set: {e}"))?;
        *i.keys.write().unwrap_or_else(|e| e.into_inner()) = Some(Keys {
            set,
            fetched: self.now(),
        });
        counted!("oidc.key sets fetched");
        Ok(())
    }

    /// Fetch `i`'s key set, unless a fetch is already out, a failure's
    /// backoff is running, or as many requests to providers are out as may
    /// be. Whether a fetch was made.
    fn refresh(&self, i: &Issuer) -> bool {
        // Taken first, so a fetch it holds back has claimed nothing else.
        let Some(_request) = self.request() else {
            return false;
        };
        if !i.fetching.lock().unwrap_or_else(|e| e.into_inner()).begin(self.now()) {
            sometimes!("oidc.a key set fetch was not made while one was out or its backoff ran", true);
            counted!("oidc.key set fetches not made while the provider is unavailable");
            return false;
        }
        let attempt = Attempt {
            retry: &i.fetching,
            clock: &self.clock,
            claimed: true,
            done: false,
        };
        let fetched = self.fetch_keys(i);
        if fetched.is_err() {
            counted!("oidc.key set fetches failed");
        }
        self.note_failure(i, &i.keys_failure, "key set", fetched.as_ref().err().map(String::as_str));
        attempt.finish(fetched.is_ok());
        true
    }

    /// Tell the operator's log how `i`'s `endpoint` went (ledger L-1887):
    /// `why` it failed, as [`failure_said`] lets, or, once, that it answers
    /// again after a failure. A LOGON refused meanwhile reads only "the
    /// identity provider is unavailable" on the trail, which carries nothing
    /// a remote party wrote: this line is where the reason goes.
    fn note_failure(&self, i: &Issuer, slot: &Mutex<Option<Failure>>, endpoint: &str, why: Option<&str>) {
        let now = self.now();
        let mut last = slot.lock().unwrap_or_else(|e| e.into_inner());
        match why {
            Some(why) => {
                if failure_said(last.as_ref(), why, now) {
                    engram_observe::log_warn!(
                        "[engram-oidc] the identity provider {}: its {endpoint} could not be asked: {}; a LOGON that \
                         needs it is refused as the provider unavailable until it answers",
                        engram_observe::escape_for_log(&i.settings.issuer),
                        engram_observe::escape_for_log(why)
                    );
                    counted!("oidc.provider failures told the operator");
                    *last = Some(Failure {
                        why: why.to_string(),
                        said_at: now,
                    });
                }
            }
            None => {
                if last.take().is_some() {
                    engram_observe::log_line!(
                        "[engram-oidc] the identity provider {}: its {endpoint} answers again",
                        engram_observe::escape_for_log(&i.settings.issuer)
                    );
                }
            }
        }
    }

    /// The key for `kid`: from the cache, refetched when stale or when the
    /// `kid` is unknown — the latter at most once per [`FORCED_REFETCH`] —
    /// and neither while a fetch is out, a failure's backoff runs or the
    /// most requests at once are out. A miss is [`KeyMiss::Unavailable`]
    /// when the provider could not be asked for the key, so the LOGON is
    /// refused as transient rather than as naming a key that does not exist,
    /// and says when the ration lets the next fetch be made.
    fn key(&self, i: &Issuer, kid: Option<&str>) -> Result<jsonwebtoken::jwk::Jwk, KeyMiss> {
        let find = |keys: &Option<Keys>| -> Option<jsonwebtoken::jwk::Jwk> {
            let k = keys.as_ref()?;
            match kid {
                Some(kid) => k.set.find(kid).cloned(),
                None if k.set.keys.len() == 1 => k.set.keys.first().cloned(),
                None => None,
            }
        };
        let stale = i
            .keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_none_or(|k| self.now().saturating_duration_since(k.fetched) >= KEYS_MAX_AGE);
        // A fetch this LOGON needed and did not get: the key it lacks is
        // unavailable, not unknown.
        let mut held_back = false;
        if stale {
            // A stale set that is not refreshed now is still used: a flaky
            // provider does not log everyone out.
            held_back = !self.refresh(i);
        }
        if let Some(k) = find(&i.keys.read().unwrap_or_else(|e| e.into_inner())) {
            return Ok(k);
        }
        let now = self.now();
        let rationed = i
            .last_forced
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|t| now.saturating_duration_since(t) < FORCED_REFETCH);
        if rationed {
            sometimes!("oidc.an unknown key id did not force a second fetch", true);
        } else if self.refresh(i) {
            // Spent only by a fetch that was made: one an outage's backoff
            // held back leaves the ration for the provider's return.
            *i.last_forced.lock().unwrap_or_else(|e| e.into_inner()) = Some(now);
            if let Some(k) = find(&i.keys.read().unwrap_or_else(|e| e.into_inner())) {
                return Ok(k);
            }
        } else {
            held_back = true;
        }
        let fetched = i.keys.read().unwrap_or_else(|e| e.into_inner()).as_ref().map(|k| k.fetched);
        if fetched.is_none() || held_back || i.fetching.lock().unwrap_or_else(|e| e.into_inner()).unavailable() {
            // The key it lacks comes with the next fetch. Once an unknown
            // `kid` has forced one, the next waits out the minute, unless
            // the cached set goes stale first: that is refetched whatever
            // the ration.
            let forced = *i.last_forced.lock().unwrap_or_else(|e| e.into_inner());
            let not_before = fetched.zip(forced).and_then(|(fetched, forced)| {
                Some(forced.checked_add(FORCED_REFETCH)?.min(fetched.checked_add(KEYS_MAX_AGE)?))
            });
            Err(KeyMiss::Unavailable { not_before })
        } else {
            Err(KeyMiss::Unknown)
        }
    }

    /// Whether the provider says `token` is active: `None` — it could not
    /// be asked, because it failed, a failure's backoff is running or the
    /// most requests at once are out. Either way the LOGON is refused:
    /// introspection fails closed.
    fn active(&self, i: &Issuer, token: &str) -> Option<bool> {
        let Some(x) = &i.settings.introspection else {
            return Some(true);
        };
        // The cache is keyed by the token's SHA-256, never the token itself.
        let mut digest = [0u8; 32];
        digest.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, token.as_bytes()).as_ref());
        if let Some((active, at)) = i.introspected.lock().unwrap_or_else(|e| e.into_inner()).get(&digest) {
            if self.now().saturating_duration_since(*at) < x.cache {
                return Some(*active);
            }
        }
        let request = self.request()?;
        let Some(claimed) = i.introspecting.lock().unwrap_or_else(|e| e.into_inner()).begin_call(self.now()) else {
            sometimes!("oidc.introspection was not asked during its backoff", true);
            return None;
        };
        let attempt = Attempt {
            retry: &i.introspecting,
            clock: &self.clock,
            claimed,
            done: false,
        };
        let asked = self.now();
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", x.client_id, x.client_secret.as_str()));
        let answer = send_to(&x.endpoint, nobody_listens, |to, host| {
            directly(i.agent.post(to), to, host)
                .header("Authorization", format!("Basic {basic}"))
                .send_form([("token", token), ("token_type_hint", "access_token")])
        });
        let (active, why) = match answer {
            Ok(mut r) if r.status().is_success() => match r.body_mut().read_json::<Value>() {
                Ok(v) => match v["active"].as_bool() {
                    Some(active) => (Some(active), None),
                    None => (None, Some("its answer names no boolean `active`".to_string())),
                },
                Err(e) => (None, Some(format!("its answer could not be read: {e}"))),
            },
            Ok(r) => (None, Some(format!("it answered {}", r.status()))),
            Err(e) => (None, Some(said(&e))),
        };
        drop(request);
        let slow = self.now().saturating_duration_since(asked) >= SLOW_ANSWER;
        if slow {
            sometimes!("oidc.a slow introspection answer was counted as a failure", true);
            counted!("oidc.introspection answers slower than allowed");
        }
        let failed = why.or_else(|| slow.then(|| format!("it answered after more than {} s", SLOW_ANSWER.as_secs())));
        self.note_failure(i, &i.introspection_failure, "introspection endpoint", failed.as_deref());
        attempt.finish(active.is_some() && !slow);
        // Unreachable, refused, or no answer it could read: fail closed. An
        // introspection outage is a refused login, never an unchecked one.
        let Some(active) = active else {
            counted!("oidc.introspection calls failed");
            return None;
        };
        let mut cache = i.introspected.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= INTROSPECTED_CAP {
            cache.clear();
        }
        cache.insert(digest, (active, self.now()));
        Some(active)
    }
}

/// The built-in roles that administer the SERVER rather than a tenant.
const SERVER_ROLES: [&str; 4] = ["server_admin", "security_admin", "key_admin", "auditor"];

/// A token's role keys, as the roles its principal holds.
///
/// A role key names a role WITHIN the organisation's realm: `reader` from an
/// organisation bound to realm 7 is the role `reader:7`, which that realm's
/// administrator declares `FOR REALM 7` and grants — so two tenants sharing
/// one project's role keys never share a role. `tenant_admin` becomes
/// `tenant_admin:7` the same way. The built-in server roles keep their names,
/// and are taken only from an organisation the operator listed; an
/// organisation bound to no realm holds nothing else.
pub fn scope_roles(
    mapped: &crate::claims::Mapped,
    realm: Option<Realm>,
    admin_orgs: &std::collections::BTreeSet<String>,
) -> std::collections::BTreeSet<String> {
    let admin = mapped.org.as_ref().is_some_and(|o| admin_orgs.contains(o));
    mapped
        .roles
        .iter()
        .filter_map(|key| {
            if SERVER_ROLES.contains(&key.as_str()) {
                if !admin {
                    sometimes!("oidc.a server role from a tenant's organisation was not taken", true);
                }
                return admin.then(|| key.clone());
            }
            realm.map(|r| format!("{key}:{}", r.0))
        })
        .collect()
}

/// A token's claims, unverified.
fn unverified_claims(token: &str) -> Option<Value> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// The unverified `iss` of a token — used ONLY to choose which configured
/// issuer then verifies it.
fn claimed_issuer(token: &str) -> Option<String> {
    unverified_claims(token)?["iss"].as_str().map(str::to_string)
}

impl Authenticator for OidcAuthenticator {
    fn accepts(&self, creds: &Credentials<'_>) -> bool {
        matches!(creds, Credentials::Bearer { .. })
    }

    /// The token's `iss` and `sub`, unverified — what the login throttle
    /// tracks it under ([`engram_authz::issued_claim`]). Without them a token
    /// claimed nobody and was held back with its source, so another tenant's
    /// bad tokens from a shared address held back every token logon from it
    /// (remediation plan G4). A token whose subject logged on from a source
    /// answers there only to its own failures; one whose payload names no
    /// issuer and subject still claims nobody. Anyone can send a token that
    /// claims a subject, so unlike a password's name the claim is held back
    /// only at the sources it failed from, never everywhere.
    fn claimed(&self, creds: &Credentials<'_>) -> Option<String> {
        let Credentials::Bearer { token } = *creds else {
            return None;
        };
        let claims = unverified_claims(token)?;
        Some(engram_authz::issued_claim(claims["iss"].as_str()?, claims["sub"].as_str()?))
    }

    fn authenticate(&self, creds: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
        let Credentials::Bearer { token } = *creds else {
            return Err(AuthError::UnsupportedScheme(creds.scheme()));
        };
        let fail = |e: AuthError| {
            counted!("oidc.tokens refused");
            e
        };
        let unavailable = |retry: &Mutex<Retry>, not_before: Option<Instant>| {
            sometimes!("oidc.a token was refused as unavailable while its provider is", true);
            counted!("oidc.tokens refused while their provider is unavailable");
            AuthError::ProviderUnavailable {
                retry_after_ms: self.retry_after_ms(retry, not_before),
            }
        };
        let iss = claimed_issuer(token).ok_or_else(|| fail(AuthError::Malformed))?;
        let Some(i) = self.issuers.iter().find(|i| i.settings.issuer == iss) else {
            sometimes!("oidc.a token from an issuer nobody configured was refused", true);
            return Err(fail(AuthError::IssuerNotTrusted));
        };
        let header = jsonwebtoken::decode_header(token).map_err(|_| fail(AuthError::Malformed))?;
        if !i.settings.algorithms.contains(&header.alg) {
            sometimes!("oidc.a token signed with an algorithm not allowed was refused", true);
            return Err(fail(AuthError::Malformed));
        }
        let jwk = self.key(i, header.kid.as_deref()).map_err(|miss| {
            fail(match miss {
                // No key its issuer publishes made it: nothing it claims is
                // proven.
                KeyMiss::Unknown => AuthError::BadSignature,
                KeyMiss::Unavailable { not_before } => unavailable(&i.fetching, not_before),
            })
        })?;
        if jwk.common.key_algorithm.is_some_and(|ka| format!("{ka:?}") != format!("{:?}", header.alg)) {
            return Err(fail(AuthError::Malformed));
        }
        let key = DecodingKey::from_jwk(&jwk).map_err(|_| fail(AuthError::Malformed))?;
        let mut v = Validation::new(header.alg);
        v.set_issuer(&[i.settings.issuer.as_str()]);
        v.set_audience(&i.settings.audiences);
        v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        v.leeway = i.settings.leeway_secs;
        v.validate_nbf = true;
        let data = jsonwebtoken::decode::<Value>(token, &key, &v).map_err(|e| {
            use jsonwebtoken::errors::ErrorKind;
            fail(match e.kind() {
                ErrorKind::ExpiredSignature => AuthError::Expired,
                // The claims are checked only once the signature has
                // verified: the token is its issuer's, refused for what it
                // says.
                ErrorKind::InvalidAudience
                | ErrorKind::InvalidIssuer
                | ErrorKind::InvalidSubject
                | ErrorKind::ImmatureSignature
                | ErrorKind::MissingRequiredClaim(_) => AuthError::Unauthenticated,
                // Before it did, or because it did not: nothing the token
                // claims is proven, so the throttle does not hold the failure
                // against the subject it names where she is known good
                // (remediation plan M7).
                _ => AuthError::BadSignature,
            })
        })?;
        engram_observe::crash_point("oidc.between_verifying_and_mapping");
        // Refused after the signature verified: the token is its issuer's,
        // and the refusal its subject's own failure. Taken for one that
        // verified nothing, it neither charged her backoff nor cleared her
        // known-good mark where she logs on.
        let mapped = crate::claims::take(&data.claims, &i.settings.claims, &i.settings.step_up, &i.settings.audiences)
            .map_err(|why| fail(AuthError::ClaimsRefused(why.why())))?;
        match self.active(i, token) {
            Some(true) => {}
            Some(false) => {
                sometimes!("oidc.an inactive token was refused on introspection", true);
                return Err(fail(AuthError::Unauthenticated));
            }
            None => return Err(fail(unavailable(&i.introspecting, None))),
        }
        let realm = mapped.org.as_deref().and_then(|o| (self.orgs)(&iss, o));
        let roles = scope_roles(&mapped, realm, &i.settings.admin_orgs);
        let realms = realm.into_iter().collect();
        counted!("oidc.tokens verified");
        Ok(Principal::new(PrincipalParts {
            subject: mapped.subject,
            issuer: iss,
            realms,
            // Kept, so the session's realm is the organisation's binding at
            // every statement and not only here: an `UNBIND ORG` reaches a
            // session already open (remediation plan M5).
            org: mapped.org,
            roles,
            attrs: mapped.attrs,
            // When the credential was issued, not when it was presented: a
            // session revocation refuses every token issued before it, even
            // one first presented afterwards.
            authenticated_at_ms: mapped.issued_at_ms.unwrap_or(now_ms).min(now_ms),
            // A token without `iat` may have been issued before any
            // revocation, so every revocation of its subject refuses it
            // (remediation plan L2).
            issued_at_unknown: mapped.issued_at_ms.is_none(),
            expires_at_ms: mapped.expires_at_ms,
            method: Some(AuthMethod::Oidc),
            strong: mapped.strong,
            // Left out rather than refusing the token, and so said on the
            // logon's record: a grant's condition may read what is missing.
            metadata_not_taken: mapped.metadata_not_taken,
        }))
    }
}

#[cfg(test)]
mod tests {
    //! The issuer's own client held to webpki's list of distrusted public
    //! keys (RUSTSEC-2026-0382, ledger L-1809). rustls-webpki before 0.103.16
    //! accepted a certificate path through the emSign intermediates whose
    //! private keys are now public, wherever the anchors allowed one; an
    //! issuer verified against the platform's roots (`system_roots`) is where
    //! a deployment meets that. Its client is ureq's, which builds its
    //! verifier from the roots [`agent`] hands it and keeps it inside, so no
    //! test outside this module reaches the refusal's cause: a LOGON refused
    //! for it reads as the provider unavailable, as one refused for an
    //! outage does.
    //!
    //! A path through a real such intermediate needs the intermediate's
    //! private key to sign its leaf. It needs none here: webpki asks the list
    //! of every certificate on the path, the leaf's first, before it checks a
    //! signature, and a client checks the chain a server presents before the
    //! handshake's signature over it. So an endpoint presenting a certificate
    //! the issuer's authority issued over one of those public keys, and
    //! signing its handshake with a key of its own, meets the refusal a chain
    //! through the intermediate meets, at the same check, and the handshake
    //! ends there. Under 0.103.15 the certificate was taken and the
    //! handshake refused for its signature instead.

    use std::io::{Read as _, Write as _};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::AtomicU64;

    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose, PKCS_ECDSA_P384_SHA384, PublicKeyData, SanType, SubjectPublicKeyInfo,
    };
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::sign::{CertifiedKey, SingleCertAndKey};
    use rustls::{ServerConfig, ServerConnection, StreamOwned};

    use super::*;

    /// The public key of one of the intermediates the advisory names, as
    /// webpki lists it (`EMOVTLSCAG3B.spki.der`): a P-384 key's
    /// SubjectPublicKeyInfo, whose contents webpki's file holds without the
    /// outer SEQUENCE header (`30 76`), which is put back here. Public data,
    /// as any certificate carrying it shows it; the server's test of client
    /// certificates holds the same key
    /// (`a_client_chain_holding_a_distrusted_key_is_refused.rs`).
    const DISTRUSTED_SPKI: [u8; 120] = [
        0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04,
        0x00, 0x22, 0x03, 0x62, 0x00, 0x04, 0x73, 0x89, 0x7a, 0xa0, 0xeb, 0x3c, 0xfd, 0xca, 0x8b, 0x12, 0x40, 0x2f,
        0xfa, 0xf0, 0xab, 0xc4, 0xe1, 0x21, 0x2b, 0xaf, 0x8d, 0xee, 0x77, 0x8a, 0xc9, 0xee, 0x2d, 0x6d, 0xb8, 0x3f,
        0xac, 0x28, 0x0c, 0x5e, 0x05, 0x63, 0x8a, 0xe7, 0xa2, 0xac, 0xd7, 0x1c, 0x32, 0x2a, 0x8e, 0x36, 0x1c, 0xde,
        0xb9, 0xf6, 0x9c, 0x43, 0x02, 0xb9, 0xdd, 0x8d, 0x73, 0xd1, 0xcc, 0x6c, 0xaa, 0xb2, 0xcc, 0x0a, 0xee, 0x4e,
        0x21, 0x6c, 0xe9, 0x79, 0xdd, 0x51, 0x8a, 0x4a, 0xf4, 0xb6, 0x26, 0xe5, 0x68, 0x4c, 0xdd, 0x65, 0x80, 0x37,
        0xed, 0x0c, 0x85, 0x4e, 0x4c, 0xc1, 0x2f, 0x4c, 0xf8, 0x64, 0x6d, 0x0d,
    ];

    /// The issuer's authority: the `ca` its endpoints are verified against.
    fn authority() -> CertifiedIssuer<'static, KeyPair> {
        let mut ca = CertificateParams::new(Vec::<String>::new()).expect("the authority's parameters");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
        ca.distinguished_name.push(DnType::CommonName, "the identity provider's authority");
        CertifiedIssuer::self_signed(ca, KeyPair::generate().expect("a key")).expect("the authority signs itself")
    }

    /// A server certificate `ca` issued for 127.0.0.1 over `key`.
    fn leaf(ca: &CertifiedIssuer<'static, KeyPair>, key: &impl PublicKeyData) -> CertificateDer<'static> {
        let mut p = CertificateParams::new(Vec::<String>::new()).expect("the endpoint's parameters");
        p.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().expect("an address"))];
        p.distinguished_name.push(DnType::CommonName, "the identity provider");
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.signed_by(key, ca).expect("the authority signs the endpoint's certificate").der().clone()
    }

    /// An https endpoint on loopback.
    struct Endpoint {
        addr: SocketAddr,
        /// Handshakes it completed, and those that failed.
        completed: Arc<AtomicU64>,
        failed: Arc<AtomicU64>,
    }

    impl Endpoint {
        /// One presenting `cert` and signing its handshakes with `signer`,
        /// whichever key `cert` holds, answering every request with an
        /// empty key set. A certificate's key the endpoint does not hold
        /// needs `CertifiedKey::new`: `with_single_cert` refuses a key the
        /// certificate does not carry.
        fn serving(cert: CertificateDer<'static>, signer: &KeyPair) -> Endpoint {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let key = PrivateKeyDer::from_pem_slice(signer.serialize_pem().as_bytes()).expect("the signer's key");
            let signing = provider.key_provider.load_private_key(key).expect("a signing key");
            let config = Arc::new(
                ServerConfig::builder_with_provider(provider)
                    .with_protocol_versions(rustls::DEFAULT_VERSIONS)
                    .expect("the ring provider offers these versions")
                    .with_no_client_auth()
                    .with_cert_resolver(Arc::new(SingleCertAndKey::from(CertifiedKey::new(vec![cert], signing)))),
            );
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("the endpoint's address");
            let (completed, failed) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
            let (c, f) = (Arc::clone(&completed), Arc::clone(&failed));
            std::thread::spawn(move || {
                for socket in listener.incoming().flatten() {
                    match handshake(&config, socket) {
                        Ok(tls) => {
                            c.fetch_add(1, Ordering::SeqCst);
                            answer(tls);
                        }
                        Err(_) => {
                            f.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
            });
            Endpoint { addr, completed, failed }
        }

        fn url(&self) -> String {
            format!("https://{}", self.addr)
        }
    }

    /// The endpoint's side of a handshake on `socket`, completed.
    fn handshake(
        config: &Arc<ServerConfig>,
        mut socket: TcpStream,
    ) -> std::io::Result<StreamOwned<ServerConnection, TcpStream>> {
        socket.set_read_timeout(Some(Duration::from_secs(10)))?;
        socket.set_write_timeout(Some(Duration::from_secs(10)))?;
        let mut tls = ServerConnection::new(Arc::clone(config)).map_err(std::io::Error::other)?;
        while tls.is_handshaking() {
            tls.complete_io(&mut socket)?;
        }
        Ok(StreamOwned::new(tls, socket))
    }

    /// One request read, answered with an empty key set, and the session
    /// closed.
    fn answer(mut tls: StreamOwned<ServerConnection, TcpStream>) {
        let (mut seen, mut buf) = (Vec::new(), [0u8; 1024]);
        while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
            match tls.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => seen.extend_from_slice(&buf[..n]),
            }
        }
        let body = br#"{"keys":[]}"#;
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = tls.write_all(head.as_bytes()).and_then(|()| tls.write_all(body)).and_then(|()| tls.flush());
        tls.conn.send_close_notify();
        let _ = tls.flush();
    }

    /// An authenticator for the one issuer at `endpoint`, its endpoints
    /// verified against its own authority and the platform's roots, as an
    /// issuer configured with `ca` and `system_roots = true` is.
    fn verifying(endpoint: &Endpoint, ca: &CertifiedIssuer<'static, KeyPair>) -> OidcAuthenticator {
        let mut s = IssuerSettings::zitadel(endpoint.url(), vec!["engram-project".into()]);
        s.jwks_uri = Some(format!("{}/keys", endpoint.url()));
        s.trust = Some(Trust {
            ca_pem: Some(ca.pem().into_bytes()),
            system_roots: true,
        });
        OidcAuthenticator::new(vec![s], &Trust::default(), Arc::new(|_: &str, _: &str| None)).expect("configured")
    }

    /// A token naming `issuer`, signed by nothing: what a LOGON presents
    /// before any key is fetched for it.
    fn naming(issuer: &str) -> String {
        let b64 = |v: Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string());
        format!(
            "{}.{}.c2lnbmF0dXJl",
            b64(serde_json::json!({ "alg": "ES256", "kid": "k1", "typ": "JWT" })),
            b64(serde_json::json!({ "iss": issuer, "sub": "user-123", "aud": "engram-project", "exp": 4_102_444_800u64 }))
        )
    }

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

    /// A failure is told the log when it starts, when its reason changes and
    /// once per RETRY_MAX while it goes on (ledger L-1887).
    #[test]
    fn a_failure_is_told_the_log_once_per_reason_and_minute() {
        let t0 = Instant::now();
        assert!(failure_said(None, "down", t0), "a failure that starts");
        let said = Failure {
            why: "down".into(),
            said_at: t0,
        };
        assert!(!failure_said(Some(&said), "down", t0 + Duration::from_secs(5)), "the same, inside the minute");
        assert!(failure_said(Some(&said), "refused", t0 + Duration::from_secs(5)), "another reason");
        assert!(failure_said(Some(&said), "down", t0 + RETRY_MAX), "the same, a minute on");
    }

    /// An issuer whose endpoint presents a certificate its own authority
    /// issued over a public key webpki distrusts is refused by the issuer's
    /// own client, for that key, before anything is asked of it, and a LOGON
    /// naming the issuer is refused as its provider unavailable. The same
    /// authority's certificate over a key the endpoint holds, beside it, is
    /// taken and its key set read: the refusal is the key's, not the
    /// authority's or the platform's roots'.
    #[test]
    fn an_issuers_client_refuses_a_certificate_holding_a_distrusted_key_by_name() {
        let ca = authority();
        let own = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).expect("a key");
        let trusted = Endpoint::serving(leaf(&ca, &own), &own);
        let a = verifying(&trusted, &ca);
        let keys = OidcAuthenticator::get_json(&a.issuers[0], &format!("{}/keys", trusted.url()));
        assert!(keys.is_ok(), "the control: an endpoint its own authority's certificate vouches for was refused: {keys:?}");
        assert_eq!(trusted.completed.load(Ordering::SeqCst), 1, "the control's handshake did not complete");

        // Its handshake is signed with a P-384 key of its own, the kind the
        // distrusted key is, since nobody here holds that key's private half.
        let distrusted = SubjectPublicKeyInfo::from_der(&DISTRUSTED_SPKI).expect("the distrusted key parses");
        let signer = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).expect("a key");
        let endpoint = Endpoint::serving(leaf(&ca, &distrusted), &signer);
        let a = verifying(&endpoint, &ca);
        match OidcAuthenticator::get_json(&a.issuers[0], &format!("{}/keys", endpoint.url())) {
            Ok(v) => panic!(
                "a key set was read from an endpoint whose certificate holds a public key RUSTSEC-2026-0382 \
                 distrusts: a chain through a compromised authority's key verified ({v})"
            ),
            Err(e) => assert!(
                e.contains("a certificate on its chain holds a distrusted public key"),
                "refused, but not said for its key in words: {e}"
            ),
        }
        assert_eq!(endpoint.completed.load(Ordering::SeqCst), 0, "a handshake over the distrusted key completed");

        let token = naming(&endpoint.url());
        // The operator's log is told why (ledger L-1887): the trail says only
        // that the provider is unavailable.
        struct Lines(Mutex<Vec<String>>);
        impl engram_observe::log::LogSink for Lines {
            fn log(&self, _: engram_observe::log::Level, line: &str) {
                self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
            }
        }
        let lines = Arc::new(Lines(Mutex::new(Vec::new())));
        let before = engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
        let refused = a.authenticate(&Credentials::Bearer { token: &token }, 1_000).err();
        engram_observe::log::set_sink(before);
        let told: Vec<String> = std::mem::take(&mut *lines.0.lock().unwrap_or_else(|e| e.into_inner()))
            .into_iter()
            .filter(|l| l.contains(&endpoint.url()))
            .collect();
        assert!(
            told.len() == 1
                && told[0].contains("[engram-oidc]")
                && told[0].contains("key set")
                && told[0].contains("a certificate on its chain holds a distrusted public key"),
            "the operator's log was not told once, in words, why the issuer's key set could not be asked: {told:?}"
        );
        assert!(
            matches!(refused, Some(AuthError::ProviderUnavailable { .. })),
            "a LOGON naming the issuer was not refused as its provider unavailable: {refused:?}"
        );
        assert_eq!(endpoint.completed.load(Ordering::SeqCst), 0, "the LOGON's fetch completed a handshake");
        // The endpoint counts a handshake once its side of it has failed too,
        // which can be just after the client gave up.
        let deadline = Instant::now() + Duration::from_secs(10);
        while endpoint.failed.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(endpoint.failed.load(Ordering::SeqCst) >= 1, "the endpoint saw no handshake fail");
    }
}
