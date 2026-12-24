#![allow(clippy::disallowed_methods)]
//! Every `sometimes!` event OpenID Connect fires is declared by its
//! subsystem, `OidcSeam`, and every one it declares fires.
//!
//! The simulation never links this crate — its states are an identity
//! provider's, and it owns a clock and the network — so the sweep's coverage
//! floor never asks that its events fire, and `cargo xtask d3` asks only that
//! each is declared. This test is its floor, in both directions: an `oidc.`
//! event the source fires that the subsystem does not declare, a declared
//! event no source fires, and a declared event that never fired under the
//! trace. A counter counted under a name the subsystem does not know fails
//! too, and so does a crash point never reached.
//!
//! Each event is driven on this thread, inside one trace, against the
//! stand-in provider, by what it says happened, and each step asserts its
//! outcome, so an event fired for the wrong reason fails here as well. Where
//! another request must be out at the time, a thread of the test's own holds
//! it; what that thread fires is outside the trace, which is this thread's.

#[path = "support/issuer.rs"]
mod issuer;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_authz::{AuthError, Authenticator, Credentials, Principal};
use engram_key::Realm;
use engram_observe::{EventTag, register, with_trace};
use engram_oidc::{Algorithm, Introspection, IssuerSettings, OidcAuthenticator, OidcSeam, SLOW_ANSWER, Trust};
use issuer::MockIssuer;
use jsonwebtoken::Header;
use serde_json::{Value, json};
use zeroize::Zeroizing;

const AUD: &str = "engram-project";
/// Where a token carries the roles of [`AUD`], the project.
const ROLES: &str = "urn:zitadel:iam:org:project:engram-project:roles";
const ORG: &str = "org-acme";

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// A token's claims: a subject of org-acme holding `reader` there, and a
/// role another organisation granted.
fn claims(idp: &MockIssuer) -> Value {
    let t = now();
    json!({
        "iss": idp.issuer(),
        "sub": "user-123",
        "aud": [AUD],
        "iat": t,
        "nbf": t,
        "exp": t + 600,
        "urn:zitadel:iam:user:resourceowner:id": ORG,
        ROLES: {
            "reader": { ORG: "acme.example" },
            "tenant_admin": { "org-evil": "evil.example" },
        },
    })
}

/// [`claims`], with its own `jti`, so introspection's cache does not answer
/// for it.
fn claims_as(idp: &MockIssuer, jti: &str) -> Value {
    let mut c = claims(idp);
    c["jti"] = json!(jti);
    c
}

/// Org-acme is realm 7; nothing else is bound.
fn oidc(idp: &MockIssuer, tweak: impl FnOnce(&mut IssuerSettings)) -> OidcAuthenticator {
    let mut s = IssuerSettings::zitadel(idp.issuer(), vec![AUD.to_string()]);
    tweak(&mut s);
    OidcAuthenticator::new(
        vec![s],
        &Trust::default(),
        Arc::new(|_iss: &str, org: &str| (org == ORG).then_some(Realm(7))),
    )
    .expect("configured")
}

/// Asked of the stand-in's introspection endpoint, each answer trusted for a
/// minute.
fn introspected(idp: &MockIssuer) -> impl FnOnce(&mut IssuerSettings) {
    let endpoint = format!("{}/introspect", idp.issuer());
    move |s| {
        s.introspection = Some(Introspection {
            endpoint,
            client_id: "engram".into(),
            client_secret: Zeroizing::new("secret".into()),
            cache: Duration::from_secs(60),
        });
    }
}

/// [`oidc`], reading ages and backoffs against a clock the test moves: the
/// authenticator, and the clock's milliseconds since the start.
fn clocked(idp: &MockIssuer, tweak: impl FnOnce(&mut IssuerSettings)) -> (OidcAuthenticator, Arc<AtomicU64>) {
    let ms = Arc::new(AtomicU64::new(0));
    let (base, m) = (Instant::now(), Arc::clone(&ms));
    let a = oidc(idp, tweak).with_clock(Arc::new(move || base + Duration::from_millis(m.load(Ordering::Relaxed))));
    (a, ms)
}

fn verify(a: &OidcAuthenticator, token: &str) -> Result<Principal, AuthError> {
    a.authenticate(&Credentials::Bearer { token }, now() * 1000)
}

fn unavailable(refused: &Result<Principal, AuthError>) -> bool {
    matches!(refused, Err(AuthError::ProviderUnavailable { .. }))
}

/// Waits, failing the test past ten seconds, until `done`.
fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Tokens refused for what they are: one from an issuer nobody configured,
/// before any key is fetched for it; one signed with an algorithm its issuer
/// does not allow, before any key is fetched either; and one its provider
/// says is inactive.
fn refusals() {
    let (idp, rogue) = (MockIssuer::start(), MockIssuer::start());
    let a = oidc(&idp, |_| {});
    assert_eq!(verify(&a, &rogue.token(&claims(&rogue))).err(), Some(AuthError::IssuerNotTrusted));
    let rs_only = oidc(&idp, |s| s.algorithms = vec![Algorithm::RS256]);
    assert_eq!(verify(&rs_only, &idp.token(&claims(&idp))).err(), Some(AuthError::Malformed));
    assert_eq!(rogue.requests() + idp.requests(), 0, "a key was fetched for a token refused before one is");

    let idp = MockIssuer::start();
    let a = oidc(&idp, introspected(&idp));
    verify(&a, &idp.token(&claims_as(&idp, "live"))).expect("an active token verifies");
    let revoked = idp.token(&claims_as(&idp, "revoked"));
    idp.deactivate(&revoked);
    assert_eq!(verify(&a, &revoked).err(), Some(AuthError::Unauthenticated), "an inactive token was taken");
}

/// What a verified token's roles become: a role another organisation granted
/// is not taken, and nor is a server role from a tenant's organisation.
fn roles() {
    let idp = MockIssuer::start();
    let a = oidc(&idp, |_| {});
    let p = verify(&a, &idp.token(&claims(&idp))).expect("verifies");
    assert_eq!(
        p.roles().clone(),
        ["reader:7".to_string()].into_iter().collect::<BTreeSet<_>>(),
        "a role another organisation granted was taken"
    );
    let mut c = claims(&idp);
    c[ROLES] = json!({
        "security_admin": { ORG: "acme.example" },
        "tenant_admin": { ORG: "acme.example" },
    });
    let p = verify(&a, &idp.token(&c)).expect("verifies");
    assert_eq!(
        p.roles().clone(),
        ["tenant_admin:7".to_string()].into_iter().collect::<BTreeSet<_>>(),
        "a tenant's token conferred a server role"
    );
}

/// An unknown key id forces one refetch, and the next one inside the minute
/// forces none.
fn an_unknown_key_id() {
    let idp = MockIssuer::start();
    let a = oidc(&idp, |_| {});
    verify(&a, &idp.token(&claims(&idp))).expect("verifies, and the key set is cached");
    for kid in ["invented-1", "invented-2"] {
        let mut h = Header::new(Algorithm::ES256);
        h.kid = Some(kid.into());
        assert_eq!(verify(&a, &idp.token_with(h, &claims(&idp), None)).err(), Some(AuthError::BadSignature));
    }
    assert_eq!(idp.jwks_fetches(), 2, "two invented key ids, one forced fetch");
}

/// A provider that is down is asked once per backoff: a key-set fetch is not
/// made while its backoff runs, nor introspection asked during its own, and
/// each LOGON meanwhile is refused at once as its provider being
/// unavailable.
fn backoffs() {
    let idp = MockIssuer::start();
    idp.set_down(true);
    let (a, clock) = clocked(&idp, |_| {});
    let token = idp.token(&claims(&idp));
    assert!(unavailable(&verify(&a, &token)), "a token whose keys could not be fetched was not refused as unavailable");
    clock.store(500, Ordering::Relaxed);
    assert!(unavailable(&verify(&a, &token)));
    assert_eq!(idp.requests(), 1, "the key set was fetched again inside its backoff");

    let idp = MockIssuer::start();
    let (a, clock) = clocked(&idp, introspected(&idp));
    verify(&a, &idp.token(&claims_as(&idp, "live"))).expect("active");
    idp.set_introspection_down(true);
    let before = idp.requests();
    assert!(unavailable(&verify(&a, &idp.token(&claims_as(&idp, "first")))));
    clock.store(100, Ordering::Relaxed);
    assert!(unavailable(&verify(&a, &idp.token(&claims_as(&idp, "second")))));
    assert_eq!(idp.requests(), before + 1, "introspection was asked inside its backoff");
}

/// One request to a provider is out at once by default: while another
/// thread's waits on a provider that never answers, a LOGON that needs one
/// more is refused at once, and nothing more is asked.
fn requests_at_once() {
    let idp = MockIssuer::start();
    idp.set_blackholed(true);
    let a = Arc::new(oidc(&idp, |_| {}));
    let token = idp.token(&claims(&idp));
    let (a2, t2) = (Arc::clone(&a), token.clone());
    let out = std::thread::spawn(move || verify(&a2, &t2).is_ok());
    until("the provider holding the first request", || idp.held() == 1);
    let started = Instant::now();
    assert!(unavailable(&verify(&a, &token)), "a LOGON past the requests at once was not refused as unavailable");
    assert!(started.elapsed() < Duration::from_secs(1), "a LOGON waited beside the request out");
    assert_eq!(idp.requests(), 1, "a second request went out while the one allowed was");
    idp.set_blackholed(false);
    assert!(out.join().expect("joined"), "the request that was out completes, and its token verifies");
}

/// An introspection answer slower than `SLOW_ANSWER` is still the answer,
/// and counts as a failure: the next LOGON is refused at once as
/// unavailable. The provider holds the call while the test moves the clock
/// past `SLOW_ANSWER`, so nothing waits that long.
fn a_slow_answer() {
    let idp = MockIssuer::start();
    let (a, clock) = clocked(&idp, introspected(&idp));
    verify(&a, &idp.token(&claims_as(&idp, "warm"))).expect("active, and the key set is cached");
    idp.set_blackholed(true);
    let (held, moved) = (idp.clone(), Arc::clone(&clock));
    let slow = u64::try_from(SLOW_ANSWER.as_millis()).expect("milliseconds");
    let mover = std::thread::spawn(move || {
        until("the provider holding the introspection call", || held.held() == 1);
        moved.store(slow, Ordering::Relaxed);
        held.release(1);
    });
    verify(&a, &idp.token(&claims_as(&idp, "slow"))).expect("a slow answer is still the answer");
    mover.join().expect("joined");
    idp.set_blackholed(false);
    let before = idp.requests();
    assert!(unavailable(&verify(&a, &idp.token(&claims_as(&idp, "next")))), "a slow answer did not back off");
    assert_eq!(idp.requests(), before, "introspection was asked at once after an answer slower than SLOW_ANSWER");
}

#[test]
fn every_oidc_event_is_declared_and_fires() {
    // Panics, naming every missing category, if any of the four is empty.
    let registration = register::<OidcSeam>();
    let declared: BTreeSet<&str> = registration.sometimes_events().iter().map(|e| e.0).collect();
    let declared_counters: BTreeSet<&str> = registration.counters().iter().map(|c| c.0).collect();

    // Every event the source fires is declared, and nothing is declared that
    // the source no longer fires.
    let in_source = fired_in_source();
    assert!(in_source.len() >= 11, "only {} events read from the source: the scan is broken", in_source.len());
    let undeclared: Vec<&String> = in_source.iter().filter(|e| !declared.contains(e.as_str())).collect();
    assert!(
        undeclared.is_empty(),
        "OpenID Connect fires `sometimes!` events its subsystem does not declare, which no coverage floor sees: \
         {undeclared:?}"
    );
    let stale: Vec<&&str> = declared.iter().filter(|d| !in_source.contains(**d)).collect();
    assert!(stale.is_empty(), "the subsystem declares events no OpenID Connect source fires: {stale:?}");

    // Every declared event fires.
    let ((), trace) = with_trace(|| {
        refusals();
        roles();
        an_unknown_key_id();
        backoffs();
        requests_at_once();
        a_slow_answer();
    });
    let coverage = engram_observe::coverage(registration.sometimes_events(), [&trace]);
    assert!(
        coverage.never_fired.is_empty(),
        "declared OpenID Connect events that never fired: {:?}. A state never reached is a claim never tested.",
        coverage.never_fired
    );
    let unseen: Vec<&String> = coverage.undeclared.iter().filter(|e| e.starts_with("oidc.")).collect();
    assert!(unseen.is_empty(), "OpenID Connect events fired and declared nowhere: {unseen:?}");
    for counter in trace.counters().keys() {
        if counter.starts_with("oidc.") {
            assert!(declared_counters.contains(counter.as_str()), "`{counter}` is counted and not registered");
        }
    }
    let passed: BTreeSet<&str> = trace
        .events()
        .iter()
        .filter(|e| e.tag == EventTag::CrashPointPassed)
        .map(|e| e.name.as_str())
        .collect();
    for point in registration.crash_points() {
        assert!(passed.contains(point.0), "the crash point `{}` was never reached", point.0);
    }
    let broken: Vec<&str> = trace.violations().iter().map(|e| e.name.as_str()).collect();
    assert!(broken.is_empty(), "invariants broken while verifying tokens: {broken:?}");
}

/// Every `sometimes!("oidc.…")` literal in this crate's source, outside a
/// `//` comment; the literal may start on a later line, as a long one does.
fn fired_in_source() -> BTreeSet<String> {
    let mut files = Vec::new();
    let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("the source directory").flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|x| x == "rs") {
                files.push(path);
            }
        }
    }
    let mut out = BTreeSet::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("a source file");
        for (at, needle) in text.match_indices("sometimes!(") {
            let line_start = text[..at].rfind('\n').map_or(0, |i| i + 1);
            if text[line_start..at].contains("//") {
                continue;
            }
            let rest = text[at + needle.len()..].trim_start();
            if let Some(name) = rest.strip_prefix('"').and_then(|r| r.split('"').next()) {
                if name.starts_with("oidc.") {
                    out.insert(name.to_string());
                }
            }
        }
    }
    out
}
