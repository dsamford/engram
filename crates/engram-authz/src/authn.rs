//! Authenticators: credentials in, a [`Principal`] out, or a refusal whose
//! client-visible form says nothing an attacker can use.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use engram_crypto::KeyRng;
use engram_key::Realm;
use engram_observe::{counted, crash_point, sometimes};

use crate::identity::{AuthMethod, Credentials, PeerCert, Principal, PrincipalParts};

/// Why authentication failed. The variants are for the AUDIT record; a client
/// sees [`AuthError::client_message`], which collapses every "who are you"
/// failure to one string — so a refusal does not reveal whether an account
/// exists, is locked, or which part of a token was wrong. A token whose
/// signature verified and whose claims are refused is said by name
/// ([`AuthError::ClaimsRefused`]): only its issuer could have made it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// The credentials did not verify.
    Unauthenticated,
    /// The token's issuer is not on the allow-list.
    IssuerNotTrusted,
    /// The credentials could not be parsed.
    Malformed,
    /// The token's signature did not verify: no key its issuer publishes
    /// made it, or it was not signed as it says. Nothing it claims was
    /// proven, so it may name anyone's subject.
    BadSignature,
    /// The credential has expired.
    Expired,
    /// The credential verified, and what it claims cannot be taken: the
    /// words name what was refused — a token's subject longer than the
    /// server keeps, or a certificate a strong binding names that no
    /// administrative authority issued
    /// ([`STRONG_BINDING_NEEDS_ADMINISTRATIVE_AUTHORITY`]). The credential
    /// is its issuer's, so the refusal is its subject's own failure, never
    /// one that may be anyone's ([`AuthError::verified_nothing`]), and its
    /// client is told it by name: the holder of a credential its issuer
    /// signed learns nothing from it that the credential does not say.
    ClaimsRefused(&'static str),
    /// The local account is locked after repeated failures.
    LockedOut {
        /// When the lock lifts.
        until_ms: u64,
    },
    /// No configured authenticator takes this scheme.
    UnsupportedScheme(&'static str),
    /// Too many recent failures from this source or for this principal.
    Throttled {
        /// When to try again.
        retry_after_ms: u64,
    },
    /// The identity provider that must vouch for the credential could not
    /// be asked: it is down, a failure's backoff has not passed, or the one
    /// request allowed out to it is still out. TRANSIENT — nothing about
    /// the credential was decided, so it is charged to no throttle.
    ProviderUnavailable {
        /// When to try again: what is left of the provider's backoff, or of
        /// a ration on how often it is asked when that ends later, or a
        /// short wait when neither is running and a request already out,
        /// or the most at once, is what held this one back.
        retry_after_ms: u64,
    },
}

impl AuthError {
    /// What the client is told.
    pub fn client_message(&self) -> &'static str {
        match self {
            AuthError::Expired => "the credential has expired",
            AuthError::ClaimsRefused(why) => why,
            AuthError::Throttled { .. } => "too many failed attempts; try again later",
            AuthError::ProviderUnavailable { .. } => "the identity provider is unavailable; retry",
            _ => "authentication failed",
        }
    }

    /// The Neo4j status code the client receives.
    pub fn neo4j_code(&self) -> &'static str {
        match self {
            AuthError::Expired => "Neo.ClientError.Security.TokenExpired",
            AuthError::Throttled { .. } => "Neo.ClientError.Security.AuthenticationRateLimit",
            // Neo4j's own code for a provider it could not ask: a driver
            // retries a transient error rather than reporting bad credentials.
            AuthError::ProviderUnavailable { .. } => "Neo.TransientError.Security.AuthProviderFailed",
            _ => "Neo.ClientError.Security.Unauthorized",
        }
    }

    /// Whether the refusal was decided before anything the credential claims
    /// was verified: it could not be read, it names an issuer nobody trusts,
    /// or its signature did not verify. Such a credential can claim anyone,
    /// so the login throttle does not hold its failure against a claim
    /// already known good where it came from
    /// ([`crate::LoginThrottle::record_unverified_failure`]).
    pub fn verified_nothing(&self) -> bool {
        matches!(self, AuthError::Malformed | AuthError::IssuerNotTrusted | AuthError::BadSignature)
    }
}

impl std::fmt::Display for AuthError {
    /// The full account, for the audit record and the operator.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthError::Unauthenticated => f.write_str("the credentials did not verify"),
            AuthError::IssuerNotTrusted => f.write_str("the token's issuer is not trusted"),
            AuthError::Malformed => f.write_str("the credentials could not be parsed"),
            AuthError::BadSignature => f.write_str("the token's signature did not verify"),
            AuthError::Expired => f.write_str("the credential has expired"),
            AuthError::ClaimsRefused(why) => write!(f, "the token's claims were refused: {why}"),
            AuthError::LockedOut { until_ms } => {
                write!(f, "the account is locked until {until_ms}")
            }
            AuthError::UnsupportedScheme(s) => write!(f, "no authenticator takes scheme {s:?}"),
            AuthError::Throttled { retry_after_ms } => {
                write!(f, "throttled; retry after {retry_after_ms} ms")
            }
            AuthError::ProviderUnavailable { retry_after_ms } => {
                write!(f, "the identity provider is unavailable; retry after {retry_after_ms} ms")
            }
        }
    }
}

impl std::error::Error for AuthError {}

/// Turns credentials into a principal.
pub trait Authenticator: Send + Sync {
    /// Whether this authenticator takes these credentials at all.
    fn accepts(&self, creds: &Credentials<'_>) -> bool;
    /// Verify, at `now_ms`.
    fn authenticate(&self, creds: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError>;

    /// [`Authenticator::authenticate`], for credentials presented from
    /// `source`: the address the server received them from, as the login
    /// throttle names it ([`crate::LoginThrottle`]): by its
    /// [`crate::source_prefix`], an IPv6 address by its /64. An authenticator
    /// that keeps a state per source reads it — a local account's lockout,
    /// which a stranger's failures elsewhere must not set for the addresses
    /// the account logs on from — and keys it on that prefix too, whatever
    /// form of the address it is handed. The default does not.
    fn authenticate_from(&self, creds: &Credentials<'_>, source: &str, now_ms: u64) -> Result<Principal, AuthError> {
        let _ = source;
        self.authenticate(creds, now_ms)
    }

    /// The principal these credentials CLAIM, before anything verifies them:
    /// what the login throttle holds a failure against and clears on a
    /// success ([`crate::LoginThrottle`]). Never an identity.
    ///
    /// The default is the name a password is presented under, unless it
    /// spells a token's or a certificate's claim ([`issued_claim`],
    /// [`certificate_claim`]). A credential that claims nobody is held back
    /// with everything else from its source, so an authenticator that can
    /// read a claim from its credential says so: without one, a neighbour's
    /// failures at a shared address hold back every token logon from it
    /// (remediation plan G4). Only a password's name is held back wherever it
    /// is claimed from; the throttle tells the kinds apart by the forms
    /// [`issued_claim`] and [`certificate_claim`] give theirs.
    fn claimed(&self, creds: &Credentials<'_>) -> Option<String> {
        name_claim(creds)
    }
}

/// The name a password is presented under, as the throttle's claim — or
/// nobody, when the name spells a token's or a certificate's claim
/// ([`issued_claim`], [`certificate_claim`]): a name is the client's to
/// choose, and is held back wherever it is claimed from, for spraying. Under
/// a token's form it would not be; under a certificate's it would be a way
/// to fail under the identity a certificate's handshake verified.
fn name_claim(creds: &Credentials<'_>) -> Option<String> {
    creds
        .claimed()
        .filter(|n| !is_issued_claim(n) && !is_certificate_claim(n))
        .map(str::to_string)
}

/// What every [`issued_claim`] begins with, and no name a password claims
/// under does.
const ISSUED_CLAIM: &str = "\u{0}issued\u{0}";

/// What a credential that names its principal by an issuer and a subject — a
/// bearer token's `iss` and `sub`, read before the token is verified —
/// claims, as [`Authenticator::claimed`] reports it. The issuer is
/// length-prefixed, so no two pairs share a claim. Read before anything
/// verifies it, so anyone can make a token that claims it: the throttle
/// holds its failures against it only at the sources they came from, never
/// everywhere as a password's name is, since a signature cannot be guessed
/// and holding the subject back everywhere would be a lockout anyone could
/// aim. A password presented under the same text claims nobody.
pub fn issued_claim(issuer: &str, subject: &str) -> String {
    format!("{ISSUED_CLAIM}{}\u{0}{issuer}{subject}", issuer.len())
}

/// Whether `claim` is a token's ([`issued_claim`]).
pub fn is_issued_claim(claim: &str) -> bool {
    claim.starts_with(ISSUED_CLAIM)
}

/// What every [`certificate_claim`] begins with, and nothing else an
/// authenticator claims does: no [`issued_claim`] starts so, whatever issuer
/// a token names.
const CERTIFICATE_CLAIM: &str = "\u{0}certificate\u{0}";

/// What a client certificate claims, as [`Authenticator::claimed`] reports
/// it: the identity its transport verified before the LOGON was read — its
/// SPIFFE ID, else its subject, else its key — in the order a binding is
/// looked for, with which of the three it is. Verified, so not chosen by
/// whoever presents it; and in a form no token's claim takes, since a token
/// is read before anything verifies it and may name any issuer.
pub fn certificate_claim(c: &PeerCert) -> String {
    match c.spiffe_id() {
        Some(id) => format!("{CERTIFICATE_CLAIM}spiffe\u{0}{id}"),
        None if !c.subject_dn.is_empty() => format!("{CERTIFICATE_CLAIM}subject\u{0}{}", c.subject_dn),
        None => {
            let key: String = c.spki_sha256.iter().map(|b| format!("{b:02x}")).collect();
            format!("{CERTIFICATE_CLAIM}key\u{0}{key}")
        }
    }
}

/// Whether `claim` is a certificate's ([`certificate_claim`]).
pub fn is_certificate_claim(claim: &str) -> bool {
    claim.starts_with(CERTIFICATE_CLAIM)
}

/// The issuer and subject a claim ([`Authenticator::claimed`]) names: what
/// a refused LOGON's audit record names as the principal it claimed
/// (remediation plan M31). A token's is its `iss` and `sub`, as the
/// principal it claims would carry them; a password's name is under
/// `local`, the issuer of every principal a password opens — a local
/// account and the bootstrap token; and a certificate's identity is under
/// `certificate`, as `spiffe:`, `subject:` or `key:` and the identity, since
/// a certificate's principal is named by its binding, not by the identity.
pub fn claimed_identity(claim: &str) -> (String, String) {
    if let Some(rest) = claim.strip_prefix(ISSUED_CLAIM) {
        let split = rest.split_once('\u{0}').and_then(|(len, pair)| {
            let n: usize = len.parse().ok()?;
            Some((pair.get(..n)?, pair.get(n..)?))
        });
        if let Some((issuer, subject)) = split {
            return (issuer.to_string(), subject.to_string());
        }
    }
    if let Some((kind, id)) = claim.strip_prefix(CERTIFICATE_CLAIM).and_then(|rest| rest.split_once('\u{0}')) {
        return ("certificate".to_string(), format!("{kind}:{id}"));
    }
    ("local".to_string(), claim.to_string())
}

// ─── Local accounts ─────────────────────────────────────────────────────────

/// argon2id costs for local-account verifiers — OWASP's recommended 19 MiB,
/// two passes, one lane, the floor rather than the ceiling: a local account is
/// for bootstrap and emergency administration, not for every login.
pub const LOCAL_KDF: (u32, u32, u32) = (19 * 1024, 2, 1);

/// A local account.
#[derive(Debug, Clone)]
pub struct LocalAccount {
    /// The subject.
    pub subject: String,
    /// The argon2id verifier, as a PHC string. The password is never stored.
    pub verifier: String,
    /// The realms the account belongs to.
    pub realms: BTreeSet<Realm>,
    /// Its roles.
    pub roles: BTreeSet<String>,
    /// A disabled account refuses as if it did not exist.
    pub disabled: bool,
}

/// When repeated failures lock an account.
#[derive(Debug, Clone, Copy)]
pub struct Lockout {
    /// Failures in a row that lock it.
    pub after_failures: u32,
    /// How long it stays locked, from the last failure.
    pub for_ms: u64,
}

impl Default for Lockout {
    fn default() -> Self {
        Lockout {
            after_failures: 5,
            for_ms: 15 * 60 * 1000,
        }
    }
}

/// The sources a local account remembers having logged on from: at most
/// this many, the most recent kept, each an IPv4 address or an IPv6 /64
/// ([`crate::source_prefix`]). Only a success adds one, so no stranger can
/// push the owner's out. An authenticator built afresh — a server restarted —
/// knows only those it is handed ([`LocalAuthenticator::with_known_sources`]):
/// the server keeps them for it, told of each it learns
/// ([`LocalAuthenticator::on_sources_learned`]), since this crate does no I/O
/// (the owner's decision of 2026-10-17, item 64). Without them, until an
/// account logs on its every source answers to the failures from all.
pub const KNOWN_SOURCES: usize = 16;

/// A source an account has logged on from, with its failures there since.
#[derive(Debug, Clone)]
struct KnownSource {
    source: String,
    failures: u32,
    last_failure_ms: u64,
}

#[derive(Debug, Clone)]
struct AccountState {
    account: LocalAccount,
    /// Its failures from every source.
    failures: u32,
    last_failure_ms: u64,
    /// The sources it has logged on from, least recent first. Each answers
    /// to its own failures alone, so failures elsewhere — a stranger who
    /// knows the account's name — do not lock it out of them (remediation
    /// plan M7); every other source answers to the failures from all.
    known: Vec<KnownSource>,
}

/// Locked until when, DERIVED from a count and the time of its last failure
/// rather than stored as a flag beside them: an update torn between counting
/// a failure and setting a flag cannot leave an account that should be
/// locked unlocked.
fn lock_of(failures: u32, last_failure_ms: u64, l: Lockout) -> Option<u64> {
    (failures >= l.after_failures).then(|| last_failure_ms.saturating_add(l.for_ms))
}

/// One more failure on a count — afresh once its lock has lifted.
fn one_more(failures: u32, last_failure_ms: u64, l: Lockout, now_ms: u64) -> u32 {
    let lifted = lock_of(failures, last_failure_ms, l).is_some_and(|u| now_ms >= u);
    if lifted { 1 } else { failures.saturating_add(1) }
}

impl AccountState {
    /// Locked by its failures from every source.
    fn locked_until(&self, l: Lockout) -> Option<u64> {
        lock_of(self.failures, self.last_failure_ms, l)
    }

    /// Locked as `source` finds it: a source it has logged on from by the
    /// failures there, any other by the failures from every source.
    fn locked_until_from(&self, source: Option<&str>, l: Lockout) -> Option<u64> {
        match self.known_source(source) {
            Some(k) => lock_of(k.failures, k.last_failure_ms, l),
            None => self.locked_until(l),
        }
    }

    fn known_source(&self, source: Option<&str>) -> Option<&KnownSource> {
        let source = source?;
        self.known.iter().find(|k| k.source == source)
    }

    /// The account after a failure from `source`, counted wherever it came
    /// from and at a source it has logged on from.
    fn failed(&self, source: Option<&str>, l: Lockout, now_ms: u64) -> AccountState {
        let mut next = self.clone();
        next.failures = one_more(self.failures, self.last_failure_ms, l, now_ms);
        next.last_failure_ms = now_ms;
        if let Some(k) = next.known.iter_mut().find(|k| Some(k.source.as_str()) == source) {
            k.failures = one_more(k.failures, k.last_failure_ms, l, now_ms);
            k.last_failure_ms = now_ms;
        }
        next
    }

    /// A success from `source`: its failures there are forgiven, and it is
    /// known. So are the failures from every source, unless they have locked
    /// the account: a success from a source they do not hold to that lock is
    /// no sign of who failed elsewhere, and the lock stands until it lifts.
    /// What it changed in the sources it knows, if anything.
    fn succeeded(&mut self, source: Option<&str>, l: Lockout, now_ms: u64) -> Option<SourcesChange> {
        if self.locked_until(l).is_none_or(|u| now_ms >= u) {
            self.failures = 0;
        }
        let source = source?;
        // Its most recent already: forgiven there, and nothing else moves.
        if let Some(last) = self.known.last_mut().filter(|k| k.source == source) {
            last.failures = 0;
            last.last_failure_ms = 0;
            return None;
        }
        let before = self.known.len();
        self.known.retain(|k| k.source != source);
        let change = if self.known.len() < before {
            SourcesChange::Reordered
        } else {
            SourcesChange::Learned
        };
        if self.known.len() >= KNOWN_SOURCES {
            self.known.remove(0);
        }
        self.known.push(KnownSource {
            source: source.to_string(),
            failures: 0,
            last_failure_ms: 0,
        });
        Some(change)
    }
}

/// What a success changed in the sources a local account knows, as
/// [`LocalAuthenticator::on_sources_learned`] is told it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourcesChange {
    /// A source it had not logged on from is known now, and — when it knew
    /// [`KNOWN_SOURCES`] already — its least recent was let go: which
    /// sources it knows changed.
    Learned,
    /// One it knew moved to its most recent. Which sources it knows did not
    /// change, only the order they are let go in once a new one is learned
    /// past [`KNOWN_SOURCES`]: what an account logging on from two or more
    /// addresses in turn does at almost every logon.
    Reordered,
}

/// Hash a password into an argon2id PHC verifier, salted from `rng`.
pub fn hash_password(password: &str, rng: &dyn KeyRng, kdf: (u32, u32, u32)) -> Result<String, AuthError> {
    let mut salt = [0u8; 16];
    rng.fill(&mut salt).map_err(|_| AuthError::Malformed)?;
    let params = Params::new(kdf.0, kdf.1, kdf.2, None).map_err(|_| AuthError::Malformed)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_with_salt(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| AuthError::Malformed)
}

/// Local password accounts: bootstrap and emergency administration only.
/// Service identities use certificates or OIDC client credentials, never a
/// password.
pub struct LocalAuthenticator {
    accounts: RwLock<BTreeMap<String, AccountState>>,
    lockout: Lockout,
    /// Verified against when the account does not exist, or is locked, so a
    /// missing account and a locked one cost what a wrong password costs and
    /// timing does not tell them apart. Hashed at the costs of the most
    /// costly verifier configured.
    decoy: String,
    /// Told when a success changed the sources an account knows
    /// ([`LocalAuthenticator::on_sources_learned`]).
    learned: Option<SourcesLearned>,
}

/// What [`LocalAuthenticator::on_sources_learned`] calls: handed the
/// authenticator, to read every account's known sources from
/// ([`LocalAuthenticator::known_sources`]), and what changed.
type SourcesLearned = Box<dyn Fn(&LocalAuthenticator, SourcesChange) + Send + Sync>;

impl LocalAuthenticator {
    /// An authenticator over `accounts`. `rng` salts the decoy verifier.
    pub fn new(accounts: Vec<LocalAccount>, lockout: Lockout, rng: &dyn KeyRng) -> Self {
        Self::with_kdf(accounts, lockout, rng, LOCAL_KDF)
    }

    /// [`LocalAuthenticator::new`] with the decoy hashed at `kdf` when no
    /// account's verifier names its costs — tests use cheap parameters.
    /// Otherwise the decoy takes the costs of the most costly verifier among
    /// the accounts (memory times passes, then lanes): with a decoy cheaper
    /// than an account, the time a refusal took told a name that does not
    /// exist from that account (remediation plan M7).
    #[doc(hidden)]
    pub fn with_kdf(
        accounts: Vec<LocalAccount>,
        lockout: Lockout,
        rng: &dyn KeyRng,
        kdf: (u32, u32, u32),
    ) -> Self {
        let strongest = accounts
            .iter()
            .filter_map(|a| kdf_of(&a.verifier))
            .max_by_key(|&(m, t, p)| (u64::from(m) * u64::from(t), p))
            .unwrap_or(kdf);
        let decoy = hash_password("decoy", rng, strongest).unwrap_or_default();
        LocalAuthenticator {
            accounts: RwLock::new(
                accounts
                    .into_iter()
                    .map(|a| {
                        (
                            a.subject.clone(),
                            AccountState {
                                account: a,
                                failures: 0,
                                last_failure_ms: 0,
                                known: Vec::new(),
                            },
                        )
                    })
                    .collect(),
            ),
            lockout,
            decoy,
            learned: None,
        }
    }

    /// The authenticator, its accounts knowing the sources `known` names
    /// for them — each account's least recent first, as
    /// [`LocalAuthenticator::known_sources`] gives them — as if each had
    /// logged on from them: what the server kept of them across a restart
    /// (the owner's decision of 2026-10-17, item 64). At each, a stranger's
    /// failures elsewhere neither lock the account out nor count against it.
    /// A subject no account has is passed over, an empty source too, and of
    /// an account's sources only the [`KNOWN_SOURCES`] most recent are kept.
    #[must_use]
    pub fn with_known_sources(self, known: &BTreeMap<String, Vec<String>>) -> Self {
        {
            let mut accounts = self.accounts.write().unwrap_or_else(|e| e.into_inner());
            for (subject, sources) in known {
                let Some(state) = accounts.get_mut(subject) else { continue };
                for source in sources.iter().filter(|s| !s.is_empty()) {
                    state.known.retain(|k| k.source != *source);
                    state.known.push(KnownSource {
                        source: source.clone(),
                        failures: 0,
                        last_failure_ms: 0,
                    });
                }
                let over = state.known.len().saturating_sub(KNOWN_SOURCES);
                state.known.drain(..over);
            }
        }
        self
    }

    /// The authenticator, `hook` called — with it, after the account's lock
    /// is let go of — each time a success changes the sources an account
    /// knows, told what changed: one it had not logged on from is learned,
    /// and its least recent let go past [`KNOWN_SOURCES`]
    /// ([`SourcesChange::Learned`]), or one it knew moved to its most recent
    /// ([`SourcesChange::Reordered`]). The server keeps them so
    /// ([`LocalAuthenticator::known_sources`]), since this crate does no I/O.
    ///
    /// The hook runs inside the logon, on the thread verifying it: it is to
    /// note the change and return, never to wait on a disk. A reorder comes
    /// at almost every logon of an account used from two addresses in turn.
    #[must_use]
    pub fn on_sources_learned(
        mut self,
        hook: impl Fn(&LocalAuthenticator, SourcesChange) + Send + Sync + 'static,
    ) -> Self {
        self.learned = Some(Box::new(hook));
        self
    }

    /// Each account's known sources, least recent first, by subject: those
    /// it logged on from most recently, at most [`KNOWN_SOURCES`] of them,
    /// each as the login throttle counts it ([`crate::source_prefix`]). An
    /// account that knows none is left out.
    pub fn known_sources(&self) -> BTreeMap<String, Vec<String>> {
        self.accounts
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, s)| !s.known.is_empty())
            .map(|(subject, s)| (subject.clone(), s.known.iter().map(|k| k.source.clone()).collect()))
            .collect()
    }

    /// Whether `subject` is locked at `now_ms` by its failures from every
    /// source: as it is for a source it has not logged on from.
    pub fn is_locked(&self, subject: &str, now_ms: u64) -> bool {
        self.accounts
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(subject)
            .and_then(|s| s.locked_until(self.lockout))
            .is_some_and(|u| now_ms < u)
    }

    /// The argon2 costs `(m, t, p)` the decoy is hashed at; `None` if it
    /// could not be hashed.
    pub fn decoy_kdf(&self) -> Option<(u32, u32, u32)> {
        kdf_of(&self.decoy)
    }

    fn verify(phc: &str, password: &str) -> bool {
        let a = Argon2::default();
        a.verify_password(password.as_bytes(), phc).is_ok()
    }

    /// Verify `creds`, presented from `source` when the caller knows it.
    /// Without one, the account is locked as it is for a source it has never
    /// logged on from, and no source is learned.
    ///
    /// A source is known by its [`crate::source_prefix`], as the login
    /// throttle knows it: an IPv6 address by its /64. Known by the whole
    /// address, an account lost its protection at its host's next privacy
    /// address, and a stranger who knew its name could lock it out there
    /// before it logged on. A neighbour within the same /64 can lock it out
    /// there, as one behind the same IPv4 NAT can.
    fn authenticate_at(&self, creds: &Credentials<'_>, source: Option<&str>, now_ms: u64) -> Result<Principal, AuthError> {
        let Credentials::Basic {
            principal,
            password,
        } = *creds
        else {
            return Err(AuthError::UnsupportedScheme(creds.scheme()));
        };
        let prefixed = source.map(crate::throttle::source_prefix);
        let source = prefixed.as_deref();
        let known = self
            .accounts
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(principal)
            .filter(|s| !s.account.disabled)
            .cloned();
        let Some(state) = known else {
            let _ = Self::verify(&self.decoy, password);
            counted!("authz.login failures");
            return Err(AuthError::Unauthenticated);
        };
        if let Some(until) = state.locked_until_from(source, self.lockout).filter(|u| now_ms < *u) {
            // At an unknown account's cost, the decoy's key stretching:
            // refused without it, a locked account answered at once, and
            // about six attempts at a name told it from one that does not
            // exist (remediation plan M7).
            let _ = Self::verify(&self.decoy, password);
            counted!("authz.login failures");
            return Err(AuthError::LockedOut { until_ms: until });
        }
        if !Self::verify(&state.account.verifier, password) {
            let mut accounts = self.accounts.write().unwrap_or_else(|e| e.into_inner());
            if let Some(s) = accounts.get_mut(principal) {
                // The counts and their times are published TOGETHER, in one
                // assignment: a panic before it leaves the account exactly as
                // it was, never with a count whose time says the lock lifted.
                let next = s.failed(source, self.lockout, now_ms);
                crash_point("authz.between_deciding_a_failure_and_publishing_it");
                *s = next;
                let at_source = s.known_source(source).map(|k| k.failures);
                if s.failures == self.lockout.after_failures || at_source == Some(self.lockout.after_failures) {
                    sometimes!("authz.local account locked", true);
                }
            }
            counted!("authz.login failures");
            return Err(AuthError::Unauthenticated);
        }
        let changed = {
            let mut accounts = self.accounts.write().unwrap_or_else(|e| e.into_inner());
            accounts
                .get_mut(principal)
                .and_then(|s| s.succeeded(source, self.lockout, now_ms))
        };
        // Told with the lock let go of: the hook reads every account's.
        if let (Some(change), Some(hook)) = (changed, self.learned.as_ref()) {
            hook(self, change);
        }
        counted!("authz.logins");
        Ok(Principal::new(PrincipalParts {
            subject: state.account.subject.clone(),
            issuer: "local".into(),
            realms: state.account.realms.clone(),
            org: None,
            roles: state.account.roles.clone(),
            attrs: BTreeMap::new(),
            authenticated_at_ms: now_ms,
            issued_at_unknown: false,
            expires_at_ms: None,
            method: Some(AuthMethod::Local),
            strong: false,
            metadata_not_taken: 0,
        }))
    }
}

/// The argon2 costs `(m, t, p)` a PHC verifier names, if it names them.
fn kdf_of(phc: &str) -> Option<(u32, u32, u32)> {
    let hash = argon2::PasswordHash::new(phc).ok()?;
    let p = Params::try_from(&hash).ok()?;
    Some((p.m_cost(), p.t_cost(), p.p_cost()))
}

impl Authenticator for LocalAuthenticator {
    fn accepts(&self, creds: &Credentials<'_>) -> bool {
        matches!(creds, Credentials::Basic { .. })
    }

    fn authenticate(&self, creds: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
        self.authenticate_at(creds, None, now_ms)
    }

    /// Locked out per account and source: a source the account has logged
    /// on from answers to its own failures there and to nothing else.
    fn authenticate_from(&self, creds: &Credentials<'_>, source: &str, now_ms: u64) -> Result<Principal, AuthError> {
        self.authenticate_at(creds, Some(source), now_ms)
    }
}

// ─── Certificates ───────────────────────────────────────────────────────────

/// What part of a verified certificate a binding matches on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertMatch {
    /// The SPIFFE ID in a URI SAN — workload identity.
    Spiffe(String),
    /// The exact subject distinguished name.
    SubjectDn(String),
    /// The key, by SHA-256 of its SubjectPublicKeyInfo.
    Spki([u8; 32]),
}

/// A certificate identity bound to a principal, by the SERVER's configuration.
#[derive(Debug, Clone)]
pub struct CertBinding {
    /// What to match.
    pub matches: CertMatch,
    /// The principal's subject.
    pub subject: String,
    /// Its realms.
    pub realms: BTreeSet<Realm>,
    /// Its roles.
    pub roles: BTreeSet<String>,
    /// Whether this certificate authenticates STRONGLY — a step-up. A strong
    /// binding accepts only a certificate whose chain verified to an
    /// administrative authority the transport named
    /// ([`PeerCert::administrative`], [`PeerCert::root_spki_sha256`]): the
    /// same identity from any other authority is refused by name
    /// ([`STRONG_BINDING_NEEDS_ADMINISTRATIVE_AUTHORITY`]), whatever the
    /// server's step-up policy says (the owner's decision of 2026-10-17,
    /// item 61). A workload authority can put the administrator's identity
    /// in a certificate it mints; taken as that administrator without the
    /// step-up, it administered wherever the step-up was not required.
    pub strong: bool,
}

/// What a certificate matching a strong binding ([`CertBinding::strong`]) is
/// told when its chain did not verify to an administrative authority.
pub const STRONG_BINDING_NEEDS_ADMINISTRATIVE_AUTHORITY: &str =
    "this identity is bound strongly, and is accepted only from an administrative certificate authority \
     (tls.admin_client_ca); this certificate is not from one";

/// Authenticates the client certificate the transport already verified. A
/// certificate that verified but matches no binding is refused: verification
/// proves who issued it, the binding decides who it is here.
pub struct CertificateAuthenticator {
    bindings: Vec<CertBinding>,
}

impl CertificateAuthenticator {
    /// Over `bindings`, checked in order: SPIFFE ID, then subject, then key.
    pub fn new(bindings: Vec<CertBinding>) -> Self {
        CertificateAuthenticator { bindings }
    }

    fn find(&self, c: &PeerCert) -> Option<&CertBinding> {
        let by = |f: &dyn Fn(&CertMatch) -> bool| self.bindings.iter().find(|b| f(&b.matches));
        c.spiffe_id()
            .and_then(|id| by(&|m| matches!(m, CertMatch::Spiffe(s) if s == id)))
            .or_else(|| by(&|m| matches!(m, CertMatch::SubjectDn(d) if *d == c.subject_dn)))
            .or_else(|| by(&|m| matches!(m, CertMatch::Spki(k) if *k == c.spki_sha256)))
    }
}

impl Authenticator for CertificateAuthenticator {
    fn accepts(&self, creds: &Credentials<'_>) -> bool {
        matches!(creds, Credentials::Certificate(_))
    }

    fn authenticate(&self, creds: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
        let Credentials::Certificate(c) = *creds else {
            return Err(AuthError::UnsupportedScheme(creds.scheme()));
        };
        let Some(b) = self.find(c) else {
            sometimes!("authz.a verified certificate matched no binding", true);
            counted!("authz.login failures");
            return Err(AuthError::Unauthenticated);
        };
        // Only from an administrative authority (remediation plan M2): a
        // workload authority can put any SPIFFE ID or subject in a
        // certificate it mints, the administrator's included. And only one
        // the transport named: a certificate is an administrative
        // authority's because that authority's key vouched for it, so one
        // said to be, with no root named, is not. Refused, not taken as the
        // binding's principal without the step-up: so taken, it
        // administered wherever the step-up was not required (the owner's
        // decision of 2026-10-17, item 61).
        let administrative = c.administrative && c.root_spki_sha256.is_some();
        if b.strong && !administrative {
            counted!("authz.login failures");
            return Err(AuthError::ClaimsRefused(STRONG_BINDING_NEEDS_ADMINISTRATIVE_AUTHORITY));
        }
        counted!("authz.logins");
        Ok(Principal::new(PrincipalParts {
            subject: b.subject.clone(),
            issuer: "cert".into(),
            realms: b.realms.clone(),
            org: None,
            roles: b.roles.clone(),
            attrs: BTreeMap::new(),
            authenticated_at_ms: now_ms,
            issued_at_unknown: false,
            // The chain's own end (remediation plan L1): the session ends
            // there, at a statement boundary, as a token's does at its
            // expiry. It expires after the last instant it is valid at.
            expires_at_ms: c.not_after_ms.map(|t| t.saturating_add(1)),
            method: Some(AuthMethod::Certificate),
            // An administrative authority's, checked above.
            strong: b.strong,
            metadata_not_taken: 0,
        }))
    }

    /// The identity the transport verified ([`certificate_claim`]), so a
    /// certificate is throttled under it as a password is under its name. A
    /// certificate once claimed nobody, and was held back with its source:
    /// any neighbour's failures at a shared address held back every
    /// certificate logon from it.
    fn claimed(&self, creds: &Credentials<'_>) -> Option<String> {
        match *creds {
            Credentials::Certificate(c) => Some(certificate_claim(c)),
            _ => name_claim(creds),
        }
    }
}

/// Dispatches to the first authenticator that accepts the credentials.
#[derive(Default)]
pub struct ChainAuthenticator {
    chain: Vec<Arc<dyn Authenticator>>,
}

impl ChainAuthenticator {
    /// An empty chain: every credential is refused.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an authenticator, consulted after those already added.
    pub fn with(mut self, a: Arc<dyn Authenticator>) -> Self {
        self.chain.push(a);
        self
    }
}

impl Authenticator for ChainAuthenticator {
    fn accepts(&self, creds: &Credentials<'_>) -> bool {
        self.chain.iter().any(|a| a.accepts(creds))
    }

    fn authenticate(&self, creds: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
        match self.chain.iter().find(|a| a.accepts(creds)) {
            Some(a) => a.authenticate(creds, now_ms),
            None => Err(AuthError::UnsupportedScheme(creds.scheme())),
        }
    }

    fn authenticate_from(&self, creds: &Credentials<'_>, source: &str, now_ms: u64) -> Result<Principal, AuthError> {
        match self.chain.iter().find(|a| a.accepts(creds)) {
            Some(a) => a.authenticate_from(creds, source, now_ms),
            None => Err(AuthError::UnsupportedScheme(creds.scheme())),
        }
    }

    fn claimed(&self, creds: &Credentials<'_>) -> Option<String> {
        match self.chain.iter().find(|a| a.accepts(creds)) {
            Some(a) => a.claimed(creds),
            None => name_claim(creds),
        }
    }
}

// ─── The bootstrap token ────────────────────────────────────────────────────

/// The principal name a bootstrap token is presented under, with Bolt's
/// `basic` scheme and the token as the password. No local account may take
/// it.
pub const BOOTSTRAP_PRINCIPAL: &str = "bootstrap";

/// A bootstrap token's prefix.
pub const BOOTSTRAP_TOKEN_PREFIX: &str = "egb1_";

/// A minted bootstrap token, as the password it is presented as. Zeroized on
/// drop.
///
/// There is no `Display` and no `Deref` to a string, and `Debug` shows no
/// content, so the token cannot reach a log line by being formatted — the
/// posture review's H9 was the token printed to stderr, which in a pod is a
/// log every container on the loopback it opens can reach. The server writes
/// it to an owner-only file and logs the path.
pub struct BootstrapToken(zeroize::Zeroizing<String>);

impl BootstrapToken {
    /// The token's text. The single deliberate exit, named like
    /// [`engram_crypto::Secret::expose`] so a grep finds every caller;
    /// `cargo xtask hygiene` lists every one, this crate's included.
    pub fn expose_token(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for BootstrapToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<bootstrap token>")
    }
}

/// The one-shot bootstrap token (security milestone §4.6): how the first
/// administrator is made on a server with none, with no default credential
/// anywhere.
///
/// Thirty-two random bytes, delivered once by the server in an owner-only
/// file, held in this process only — a restart mints another while the server
/// still has no administrator — and good for ONE session: the first LOGON that presents it
/// disarms it, whether or not that session goes on to do anything. The
/// session it opens holds `security_admin` and nothing else, expires with the
/// token's window, and — the transport's rule, not this type's — is accepted
/// only from loopback, and over TLS unless the server's profile is
/// `development` (decision D11).
pub struct BootstrapAuthenticator {
    armed: std::sync::Mutex<Option<Armed>>,
}

struct Armed {
    token: zeroize::Zeroizing<Vec<u8>>,
    expires_ms: u64,
}

impl BootstrapAuthenticator {
    /// No token: every bootstrap LOGON is refused.
    pub fn disarmed() -> Self {
        BootstrapAuthenticator {
            armed: std::sync::Mutex::new(None),
        }
    }

    /// Arm a fresh token, good until `now_ms + ttl_ms`. Returns the
    /// authenticator and the token, which the caller delivers once and drops.
    pub fn arm(rng: &dyn KeyRng, now_ms: u64, ttl_ms: u64) -> Result<(Self, BootstrapToken), AuthError> {
        let mut raw = [0u8; 32];
        rng.fill(&mut raw).map_err(|_| AuthError::Malformed)?;
        let mut text = String::with_capacity(BOOTSTRAP_TOKEN_PREFIX.len() + 64);
        text.push_str(BOOTSTRAP_TOKEN_PREFIX);
        for b in raw {
            text.push_str(&format!("{b:02x}"));
        }
        zeroize::Zeroize::zeroize(&mut raw);
        let token = zeroize::Zeroizing::new(text.as_bytes().to_vec());
        Ok((
            BootstrapAuthenticator {
                armed: std::sync::Mutex::new(Some(Armed {
                    token,
                    expires_ms: now_ms.saturating_add(ttl_ms),
                })),
            },
            BootstrapToken(zeroize::Zeroizing::new(text)),
        ))
    }

    /// Whether a token is armed and unexpired at `now_ms`.
    pub fn is_armed(&self, now_ms: u64) -> bool {
        self.armed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|a| now_ms < a.expires_ms)
    }

    /// Disarm without a LOGON — once the server has an administrator.
    pub fn disarm(&self) {
        *self.armed.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Equal, in time that depends on the lengths only.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl Authenticator for BootstrapAuthenticator {
    fn accepts(&self, creds: &Credentials<'_>) -> bool {
        matches!(creds, Credentials::Basic { principal, .. } if *principal == BOOTSTRAP_PRINCIPAL)
    }

    fn authenticate(&self, creds: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
        let Credentials::Basic { password, .. } = *creds else {
            return Err(AuthError::UnsupportedScheme(creds.scheme()));
        };
        let mut armed = self.armed.lock().unwrap_or_else(|e| e.into_inner());
        let Some(a) = armed.as_ref() else {
            counted!("authz.login failures");
            return Err(AuthError::Unauthenticated);
        };
        if now_ms >= a.expires_ms {
            *armed = None;
            sometimes!("authz.an expired bootstrap token was refused", true);
            counted!("authz.login failures");
            return Err(AuthError::Unauthenticated);
        }
        if !constant_time_eq(&a.token, password.as_bytes()) {
            counted!("authz.login failures");
            return Err(AuthError::Unauthenticated);
        }
        let expires = a.expires_ms;
        // Single use: disarmed by the LOGON that presents it.
        *armed = None;
        sometimes!("authz.a bootstrap token was consumed", true);
        counted!("authz.logins");
        Ok(Principal::new(PrincipalParts {
            subject: BOOTSTRAP_PRINCIPAL.into(),
            issuer: "local".into(),
            realms: BTreeSet::new(),
            org: None,
            roles: [crate::model::BuiltinRole::SecurityAdmin.name()].into_iter().collect(),
            attrs: BTreeMap::new(),
            authenticated_at_ms: now_ms,
            issued_at_unknown: false,
            expires_at_ms: Some(expires),
            method: Some(AuthMethod::Bootstrap),
            strong: false,
            metadata_not_taken: 0,
        }))
    }
}
