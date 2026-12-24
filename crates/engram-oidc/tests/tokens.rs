#![allow(clippy::disallowed_methods)]
//! OpenID Connect bearer tokens (security milestone §4.3), against a stand-in
//! provider signing with real ES256 keys: what verifies and what it becomes,
//! and everything that must not — an issuer nobody configured, a forbidden
//! algorithm, another key, a wrong audience, an expired or not-yet-valid
//! token, an inactive one — plus the key cache's rationing, rotation, a
//! provider outage, and introspection failing closed.

#[path = "support/issuer.rs"]
mod issuer;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_authz::{AuthError, AuthMethod, Authenticator, Credentials, Principal};
use engram_key::Realm;
use engram_oidc::{
    Algorithm, FORCED_REFETCH, Introspection, IssuerSettings, KEYS_MAX_AGE, OidcAuthenticator, RETRY_FIRST,
    SLOW_ANSWER, Trust,
};
use issuer::MockIssuer;
use jsonwebtoken::Header;
use serde_json::{Value, json};
use zeroize::Zeroizing;

const AUD: &str = "engram-project";
const ORG: &str = "org-acme";
/// Where a token carries the roles of [`AUD`], the project.
const ROLES: &str = "urn:zitadel:iam:org:project:engram-project:roles";

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn claims(idp: &MockIssuer) -> Value {
    let t = now();
    json!({
        "iss": idp.issuer(),
        "sub": "user-123",
        "aud": [AUD, "another-client"],
        "iat": t,
        "nbf": t,
        "exp": t + 600,
        "amr": ["pwd", "mfa"],
        "urn:zitadel:iam:user:resourceowner:id": ORG,
        ROLES: {
            "reader": { ORG: "acme.example" },
            "tenant_admin:7": { "org-evil": "evil.example" },
        },
    })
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

fn verify(a: &OidcAuthenticator, token: &str) -> Result<Principal, AuthError> {
    a.authenticate(&Credentials::Bearer { token }, now() * 1000)
}

/// Whether `refused` refused the token as its provider being unavailable,
/// whatever it said about when to try again.
fn unavailable(refused: &Option<AuthError>) -> bool {
    matches!(refused, Some(AuthError::ProviderUnavailable { .. }))
}

#[test]
fn a_token_from_a_trusted_issuer_becomes_a_principal_of_the_realm_its_organisation_is_bound_to() {
    let idp = MockIssuer::start();
    let a = oidc(&idp, |_| {});
    let c = claims(&idp);
    let p = verify(&a, &idp.token(&c)).expect("verifies");
    assert_eq!(p.subject(), "user-123");
    assert_eq!(p.issuer(), idp.issuer());
    assert_eq!(p.method(), AuthMethod::Oidc);
    assert_eq!(p.realms().iter().copied().collect::<Vec<_>>(), vec![Realm(7)], "the server's binding, not the claim");
    assert_eq!(
        p.org(),
        Some(ORG),
        "the organisation is kept, so a session's realm follows its binding after LOGON"
    );
    assert_eq!(
        p.roles().clone(),
        ["reader:7".to_string()].into_iter().collect::<BTreeSet<_>>(),
        "a role of the organisation's realm; a role granted by another organisation is not taken"
    );
    assert!(p.is_strong(), "mfa is a step-up");
    assert_eq!(p.expires_at_ms(), c["exp"].as_u64().map(|e| e * 1000));
    assert_eq!(
        p.authenticated_at_ms(),
        c["iat"].as_u64().expect("iat") * 1000,
        "authenticated when issued, so a session revocation reaches tokens issued before it"
    );

    // An organisation nobody bound belongs to no realm: it authenticates and
    // reads nothing.
    let mut other = claims(&idp);
    other["urn:zitadel:iam:user:resourceowner:id"] = json!("org-unbound");
    let p = verify(&a, &idp.token(&other)).expect("verifies");
    assert!(p.realms().is_empty());
    assert!(p.roles().is_empty());
}

/// A token minted for a client of another project, which names this server's
/// project in `aud` beside its own, confers no role here. Zitadel's generic
/// claim, `urn:zitadel:iam:org:project:roles`, holds the roles of the
/// requesting client's own project, so taken as this server's role keys, a
/// client of any project of the provider could confer its own
/// `tenant_admin` here, in the token's organisation's realm. A project's
/// roles are under its own claim, `urn:zitadel:iam:org:project:<id>:roles`,
/// and the claim read is that of each project this issuer is configured
/// with that the token names in `aud`: never another project's, and never
/// one of this issuer's projects the token was not minted for.
#[test]
fn a_token_of_another_projects_client_naming_this_project_in_aud_is_given_no_role_here() {
    const OTHER: &str = "another-project";
    const SECOND: &str = "engram-second-project";
    let idp = MockIssuer::start();
    let a = oidc(&idp, |s| s.audiences.push(SECOND.to_string()));
    let t = now();
    let theirs = json!({
        "iss": idp.issuer(),
        "sub": "user-123",
        "aud": [AUD, OTHER],
        "iat": t,
        "nbf": t,
        "exp": t + 600,
        "urn:zitadel:iam:user:resourceowner:id": ORG,
        // The requesting client's project's roles, granted in the token's
        // own organisation, under the generic claim and the project's own.
        "urn:zitadel:iam:org:project:roles": { "tenant_admin": { ORG: "acme.example" } },
        format!("urn:zitadel:iam:org:project:{OTHER}:roles"): { "tenant_admin": { ORG: "acme.example" } },
        // A project of this issuer's that the token does not name in `aud`.
        format!("urn:zitadel:iam:org:project:{SECOND}:roles"): { "writer": { ORG: "acme.example" } },
    });
    let p = verify(&a, &idp.token(&theirs)).expect("it verifies: its audience names this server's project");
    assert!(
        p.roles().is_empty(),
        "a role of another project, or of a project the token was not minted for, was taken as this server's: {:?}",
        p.roles()
    );
    // This server's project's own claim is where its roles are read, still
    // only those granted in the token's own organisation.
    let mut ours = theirs.clone();
    ours[ROLES] = json!({ "reader": { ORG: "acme.example" }, "auditor": { "org-evil": "evil.example" } });
    let p = verify(&a, &idp.token(&ours)).expect("verifies");
    assert_eq!(
        p.roles().clone(),
        ["reader:7".to_string()].into_iter().collect::<BTreeSet<_>>(),
        "the roles of this server's project, granted in the token's own organisation"
    );
    // `roles_claim` still names one claim, which is read whatever the token
    // names: an operator's choice.
    let named = oidc(&idp, |s| s.claims.roles = Some("urn:zitadel:iam:org:project:roles".to_string()));
    let p = verify(&named, &idp.token(&theirs)).expect("verifies");
    assert_eq!(
        p.roles().clone(),
        ["tenant_admin:7".to_string()].into_iter().collect::<BTreeSet<_>>(),
        "a named roles claim is the one read"
    );
}

/// A token without `iat` says nothing of when it was issued, so a session
/// revocation cannot tell it from one issued before it. While its subject
/// has a `REVOKE SESSIONS` record it is refused at LOGON, and a session it
/// opened is refused at its next statement and stopped while one runs,
/// however recently it was presented (remediation plan L2). A token that
/// says when it was issued is judged by that, and another subject's by its
/// own record.
#[test]
fn a_token_without_iat_is_refused_after_revoke_sessions() {
    use engram_authz::{CompileError, PolicySnapshot, SessionPolicy, Validity};
    let idp = MockIssuer::start();
    let a = oidc(&idp, |_| {});
    let mut undated = claims(&idp);
    undated.as_object_mut().expect("the claims").remove("iat");
    let p = verify(&a, &idp.token(&undated)).expect("a token without iat verifies");
    let t = now() * 1000;
    let mut snapshot = PolicySnapshot::new();
    let open = SessionPolicy::compile(&p, &snapshot, t).expect("with nothing revoked it logs on");

    // Revoked a minute before it was presented: a token issued before then
    // is refused, and this one may have been.
    snapshot.revoke_sessions(p.issuer(), p.subject(), t - 60_000);
    assert_eq!(
        SessionPolicy::compile(&p, &snapshot, t).err(),
        Some(CompileError::Revoked),
        "a token without iat logged on past a revocation of its subject"
    );
    assert_eq!(open.revalidate(&snapshot, t), Validity::Revoked, "its open session runs another statement");
    assert_eq!(
        open.standing().ended(&snapshot, t),
        Some(Validity::Revoked),
        "its running statement is not stopped"
    );

    // One issued since the revocation says so, and logs on.
    let dated = verify(&a, &idp.token(&claims(&idp))).expect("verifies");
    assert!(SessionPolicy::compile(&dated, &snapshot, t).is_ok(), "a token issued after the revocation");
    // Another subject's undated token answers only to its own subject's record.
    let mut other = undated.clone();
    other["sub"] = json!("user-456");
    let q = verify(&a, &idp.token(&other)).expect("verifies");
    assert!(SessionPolicy::compile(&q, &snapshot, t).is_ok(), "another subject was refused");
}

#[test]
fn a_token_from_an_issuer_nobody_configured_is_refused_before_any_key_is_fetched() {
    let idp = MockIssuer::start();
    let rogue = MockIssuer::start();
    let a = oidc(&idp, |_| {});
    let mut c = claims(&rogue);
    c["iss"] = json!(rogue.issuer());
    assert_eq!(verify(&a, &rogue.token(&c)).err(), Some(AuthError::IssuerNotTrusted));
    assert_eq!(rogue.jwks_fetches() + rogue.discovery_fetches(), 0, "the token pointed nowhere");
    // A token signed by another key, claiming the trusted issuer: refused
    // as one whose signature did not verify, so its claim proves nothing —
    // the login throttle does not hold it against the subject it names
    // where she is known good.
    let mut forged = claims(&rogue);
    forged["iss"] = json!(idp.issuer());
    let refused = verify(&a, &rogue.token(&forged)).err();
    assert_eq!(refused, Some(AuthError::BadSignature));
    assert!(refused.is_some_and(|e| e.verified_nothing()));
}

/// A token whose signature verified and was then refused for what it says
/// — another audience, past its expiry — is its issuer's, and its subject's
/// own failure: the throttle holds it against her.
#[test]
fn a_well_signed_token_refused_for_its_claims_verified_its_subject() {
    let idp = MockIssuer::start();
    let a = oidc(&idp, |_| {});
    let mut other = claims(&idp);
    other["aud"] = json!("someone-else");
    let mut stale = claims(&idp);
    stale["exp"] = json!(now() - 120);
    for c in [other, stale] {
        let refused = verify(&a, &idp.token(&c)).expect_err("refused");
        assert!(!refused.verified_nothing(), "{refused:?} was taken for a forgery");
    }
}

/// A subject is erased by `ERASE SUBJECT`, whose request the security
/// catalogue keeps until it is approved, and a row there holds no string
/// longer than the catalogue keeps: a token's subject longer than that could
/// log on, and its records could never be erased. Such a token is refused at
/// LOGON once its signature has verified, by name, and as its subject's own
/// failure — its issuer signed it, so it is no forgery. A subject of exactly
/// that length logs on.
#[test]
fn a_token_whose_subject_is_longer_than_the_catalogue_keeps_is_refused() {
    let idp = MockIssuer::start();
    let a = oidc(&idp, |_| {});
    let most = engram_authz::catalogue::MAX_ROW_STRING;
    let mut long = claims(&idp);
    long["sub"] = json!("s".repeat(most + 1));
    let refused = match verify(&a, &idp.token(&long)) {
        Ok(p) => panic!("a token whose subject of {} bytes the catalogue cannot keep was taken", p.subject().len()),
        Err(e) => e,
    };
    assert!(!refused.verified_nothing(), "{refused:?}: a token its issuer signed was taken for a forgery");
    assert!(matches!(refused, AuthError::ClaimsRefused(_)), "{refused:?}");
    assert!(
        refused.client_message().contains("subject is longer than this server keeps"),
        "the refusal does not say why: {}",
        refused.client_message()
    );
    let mut longest = claims(&idp);
    longest["sub"] = json!("s".repeat(most));
    let p = verify(&a, &idp.token(&longest)).expect("a subject as long as the catalogue keeps logs on");
    assert_eq!(p.subject().len(), most);
}

#[test]
fn a_forbidden_algorithm_another_audience_and_a_token_out_of_its_window_are_refused() {
    let idp = MockIssuer::start();
    let a = oidc(&idp, |_| {});
    // The classic confusion: HS256 with the provider's public key as the
    // secret.
    let mut h = Header::new(Algorithm::HS256);
    h.kid = Some("k1".into());
    let confused = idp.token_with(h, &claims(&idp), Some(&idp.public_key()));
    assert!(verify(&a, &confused).is_err());
    // `alg: none` is not a token.
    let none = format!(
        "{}.{}.",
        base64_url(br#"{"alg":"none","typ":"JWT"}"#),
        base64_url(claims(&idp).to_string().as_bytes())
    );
    assert!(verify(&a, &none).is_err());
    // An audience that is not this server's.
    let mut c = claims(&idp);
    c["aud"] = json!("someone-else");
    assert_eq!(verify(&a, &idp.token(&c)).err(), Some(AuthError::Unauthenticated));
    // Expired, past the leeway.
    let mut c = claims(&idp);
    c["exp"] = json!(now() - 120);
    assert_eq!(verify(&a, &idp.token(&c)).err(), Some(AuthError::Expired));
    // Not valid yet.
    let mut c = claims(&idp);
    c["nbf"] = json!(now() + 3600);
    assert!(verify(&a, &idp.token(&c)).is_err());
    // No subject.
    let mut c = claims(&idp);
    c.as_object_mut().expect("object").remove("sub");
    assert!(verify(&a, &idp.token(&c)).is_err());
    // Garbage.
    assert_eq!(verify(&a, "not.a.token").err(), Some(AuthError::Malformed));
    // An issuer configured for RS256 alone refuses an ES256 token, however
    // well signed: the allow-list is the operator's, not the token's.
    let rs_only = oidc(&idp, |s| s.algorithms = vec![Algorithm::RS256]);
    assert_eq!(verify(&rs_only, &idp.token(&claims(&idp))).err(), Some(AuthError::Malformed));
    // A configuration allowing a shared-secret algorithm is refused outright.
    let mut s = IssuerSettings::zitadel(idp.issuer(), vec![AUD.into()]);
    s.algorithms.push(Algorithm::HS256);
    assert!(OidcAuthenticator::new(vec![s], &Trust::default(), Arc::new(|_: &str, _: &str| None)).is_err());
}

fn base64_url(b: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

#[test]
fn an_unknown_key_id_forces_one_fetch_a_minute_and_a_rotated_key_is_picked_up() {
    let idp = MockIssuer::start();
    let a = oidc(&idp, |_| {});
    verify(&a, &idp.token(&claims(&idp))).expect("verifies");
    let after_first = idp.jwks_fetches();
    assert_eq!(after_first, 1, "the key set is fetched once and cached");
    for kid in ["invented-1", "invented-2", "invented-3", "invented-4"] {
        let mut h = Header::new(Algorithm::ES256);
        h.kid = Some(kid.into());
        assert!(verify(&a, &idp.token_with(h, &claims(&idp), None)).is_err());
    }
    assert_eq!(idp.jwks_fetches(), after_first + 1, "four invented kids, one forced fetch");
    // A real rotation the next minute is picked up by the same rule: here,
    // with the ration already spent, the new key waits for it — the second
    // authenticator shows the pickup itself.
    let fresh = oidc(&idp, |_| {});
    verify(&fresh, &idp.token(&claims(&idp))).expect("the original key");
    idp.rotate();
    let p = verify(&fresh, &idp.token(&claims(&idp))).expect("a token under the rotated key verifies");
    assert_eq!(p.subject(), "user-123");
}

#[test]
fn a_provider_outage_keeps_the_cached_keys_and_refuses_what_it_cannot_verify() {
    let idp = MockIssuer::start();
    let a = oidc(&idp, |_| {});
    verify(&a, &idp.token(&claims(&idp))).expect("verifies");
    idp.set_down(true);
    verify(&a, &idp.token(&claims(&idp))).expect("the cached key set still verifies");
    let cold = oidc(&idp, |_| {});
    assert!(verify(&cold, &idp.token(&claims(&idp))).is_err(), "no cached keys: refused, not trusted");
}

#[test]
fn discovery_finds_the_keys_and_a_document_naming_another_issuer_is_refused() {
    let idp = MockIssuer::start();
    let a = oidc(&idp, |s| s.jwks_uri = None);
    verify(&a, &idp.token(&claims(&idp))).expect("discovered");
    assert_eq!(idp.discovery_fetches(), 1);
    let liar = MockIssuer::start();
    liar.lie_in_discovery("https://someone-else.example");
    let b = oidc(&liar, |s| s.jwks_uri = None);
    assert!(verify(&b, &liar.token(&claims(&liar))).is_err());
}

#[test]
fn introspection_refuses_an_inactive_token_and_fails_closed_when_it_cannot_ask() {
    let idp = MockIssuer::start();
    let a = oidc(&idp, |s| {
        s.introspection = Some(Introspection {
            endpoint: format!("{}/introspect", idp.issuer()),
            client_id: "engram".into(),
            client_secret: Zeroizing::new("secret".into()),
            cache: Duration::from_millis(200),
        });
    });
    let live = idp.token(&claims(&idp));
    verify(&a, &live).expect("active");
    let mut rc = claims(&idp);
    rc["jti"] = json!("revoked-one");
    let revoked = idp.token(&rc);
    idp.deactivate(&revoked);
    assert_eq!(verify(&a, &revoked).err(), Some(AuthError::Unauthenticated), "inactive: refused");
    idp.set_introspection_down(true);
    let mut fc = claims(&idp);
    fc["jti"] = json!("unasked");
    assert!(verify(&a, &idp.token(&fc)).is_err(), "introspection down: refused, never unchecked");
    std::thread::sleep(Duration::from_millis(250));
    assert!(verify(&a, &live).is_err(), "and a cached answer does not outlive its interval");
}

#[test]
fn plain_http_off_loopback_and_an_issuer_without_an_audience_are_refused_at_configuration() {
    let orgs = Arc::new(|_: &str, _: &str| None);
    let s = IssuerSettings::zitadel("http://idp.example", vec![AUD.into()]);
    let refused = OidcAuthenticator::new(vec![s], &Trust::default(), orgs.clone())
        .err()
        .expect("an issuer over plain http off loopback was configured");
    assert!(refused.contains("is neither https nor a loopback http address"), "{refused}");
    // Trusted to be verified, so what refuses it is the audience it lacks,
    // not an https endpoint nothing could verify.
    let s = IssuerSettings::zitadel("https://idp.example", Vec::new());
    let roots = Trust {
        ca_pem: None,
        system_roots: true,
    };
    let refused = OidcAuthenticator::new(vec![s], &roots, orgs)
        .err()
        .expect("an issuer without an audience was configured");
    assert!(refused.contains("names no audience"), "{refused}");
}

/// An issuer served over https is verified against the authorities its own
/// trust names: with none — no `ca`, and the platform's roots not taken — its
/// endpoints could be verified against nothing, and the configuration is
/// refused by name rather than every LOGON naming it failing. Its own trust
/// is what counts, not the default another issuer would take. An issuer
/// longer than a token's principal may name is refused too: its subjects'
/// records could never be erased.
#[test]
fn an_issuer_nothing_is_trusted_to_verify_or_too_long_to_keep_is_refused_at_configuration() {
    let orgs: engram_oidc::OrgRealm = Arc::new(|_: &str, _: &str| None);
    let untrusted = IssuerSettings::zitadel("https://idp.example", vec![AUD.into()]);
    let refused = OidcAuthenticator::new(vec![untrusted.clone()], &Trust::default(), Arc::clone(&orgs))
        .err()
        .expect("an https issuer nothing is trusted to verify was configured");
    assert!(refused.contains("nothing is trusted to verify it"), "{refused}");
    let roots = Trust {
        ca_pem: None,
        system_roots: true,
    };
    assert!(
        OidcAuthenticator::new(vec![untrusted.clone()], &roots, Arc::clone(&orgs)).is_ok(),
        "the control: an https issuer verified against the platform's roots"
    );
    let mut own = untrusted.clone();
    own.trust = Some(Trust::default());
    assert!(
        OidcAuthenticator::new(vec![own], &roots, Arc::clone(&orgs)).is_err(),
        "an issuer whose own trust names nothing took the default trust"
    );
    let long = IssuerSettings::zitadel(format!("https://idp.example/{}", "i".repeat(4096)), vec![AUD.into()]);
    let refused = OidcAuthenticator::new(vec![long], &roots, orgs).err().expect("an issuer longer than the catalogue keeps");
    assert!(refused.contains("the longest name the security catalogue keeps"), "{refused}");
}

#[test]
fn only_bearer_tokens_are_this_authenticators() {
    let idp = MockIssuer::start();
    let a = oidc(&idp, |_| {});
    assert!(a.accepts(&Credentials::Bearer { token: "x" }));
    assert!(!a.accepts(&Credentials::Basic { principal: "p", password: "x" }));
}

/// A token claims its issuer and subject before anything verifies it, as a
/// password claims its name: what the login throttle holds a failure
/// against, so another tenant's bad tokens from a shared address hold back
/// only what they claimed (remediation plan G4). It is read from the payload
/// alone — a token whose signature was altered claims what it says, and
/// nothing is fetched to read it — and a verified token's claim is the
/// principal it becomes. A token naming no issuer or no subject claims
/// nobody.
#[test]
fn a_token_claims_its_issuer_and_subject_before_it_is_verified() {
    let idp = MockIssuer::start();
    let a = oidc(&idp, |_| {});
    let claimed = |token: &str| a.claimed(&Credentials::Bearer { token });
    let good = idp.token(&claims(&idp));
    let want = Some(engram_authz::issued_claim(&idp.issuer(), "user-123"));
    assert_eq!(claimed(&good), want);
    let mut altered = good.clone();
    let last = altered.pop().expect("a signature");
    altered.push(if last == 'A' { 'B' } else { 'A' });
    assert_eq!(claimed(&altered), want, "an altered signature changed the claim");
    assert_eq!(idp.requests(), 0, "reading a claim asked the provider");

    let mut other = claims(&idp);
    other["sub"] = json!("user-456");
    assert_ne!(claimed(&idp.token(&other)), want);
    assert_ne!(
        engram_authz::issued_claim("https://a.example/x", "y"),
        engram_authz::issued_claim("https://a.example/", "xy"),
        "an issuer and a subject that run together another way share a claim"
    );
    for missing in ["sub", "iss"] {
        let mut c = claims(&idp);
        c.as_object_mut().expect("an object").remove(missing);
        assert_eq!(claimed(&idp.token(&c)), None, "a token with no {missing} claimed someone");
    }
    assert_eq!(claimed("not-a-token"), None);
    assert_eq!(a.claimed(&Credentials::Basic { principal: "p", password: "x" }), None);

    let p = verify(&a, &good).expect("verifies");
    assert_eq!(Some(engram_authz::issued_claim(p.issuer(), p.subject())), want);
}

#[test]
fn a_tenants_token_confers_no_server_role_unless_its_organisation_is_the_operators() {
    let idp = MockIssuer::start();
    let mut c = claims(&idp);
    c[ROLES] = json!({
        "security_admin": { ORG: "acme.example" },
        "tenant_admin": { ORG: "acme.example" },
    });
    let tenant = oidc(&idp, |_| {});
    let p = verify(&tenant, &idp.token(&c)).expect("verifies");
    assert_eq!(
        p.roles().clone(),
        ["tenant_admin:7".to_string()].into_iter().collect::<BTreeSet<_>>(),
        "the tenant administers its own realm and not the server"
    );
    let operator = oidc(&idp, |s| {
        s.admin_orgs = [ORG.to_string()].into_iter().collect();
    });
    let p = verify(&operator, &idp.token(&c)).expect("verifies");
    assert!(p.roles().contains("security_admin"), "the operator's organisation may");
}

/// [`oidc`], reading ages and backoffs against a clock the test moves: the
/// authenticator, and the clock's milliseconds since the start.
fn clocked(idp: &MockIssuer, tweak: impl FnOnce(&mut IssuerSettings)) -> (OidcAuthenticator, Arc<AtomicU64>) {
    let ms = Arc::new(AtomicU64::new(0));
    let (base, m) = (Instant::now(), Arc::clone(&ms));
    let a = oidc(idp, tweak).with_clock(Arc::new(move || base + Duration::from_millis(m.load(Ordering::Relaxed))));
    (a, ms)
}

/// Remediation plan H11(2): a failed key-set fetch records when it was made,
/// and the next waits a second, doubling with each failure in a row to a
/// minute. A LOGON inside the backoff asks the provider nothing and is
/// refused at once as the provider being unavailable — a transient refusal,
/// never "authentication failed", since nothing was decided about the token.
/// The provider answering again ends it, and while it is down a stale key
/// set it already holds keeps verifying.
#[test]
fn the_key_set_fetch_backs_off_after_a_failure() {
    let idp = MockIssuer::start();
    idp.set_down(true);
    let (a, clock) = clocked(&idp, |_| {});
    let at = |ms: u64| clock.store(ms, Ordering::Relaxed);
    let token = idp.token(&claims(&idp));

    let first = verify(&a, &token).err();
    assert_eq!(idp.requests(), 1, "the first LOGON of an outage asks once");
    assert!(unavailable(&first), "{first:?}");
    for ms in [0, 100, 500, 999] {
        at(ms);
        assert!(unavailable(&verify(&a, &token).err()));
    }
    assert_eq!(idp.requests(), 1, "a LOGON inside the backoff asked the provider");

    let (mut t, mut asked) = (0, 1);
    for wait in [1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000] {
        at(t + wait - 1);
        assert!(unavailable(&verify(&a, &token).err()));
        assert_eq!(idp.requests(), asked, "asked before its {wait} ms backoff passed");
        t += wait;
        at(t);
        assert!(unavailable(&verify(&a, &token).err()));
        asked += 1;
        assert_eq!(idp.requests(), asked, "not asked once its {wait} ms backoff passed");
    }

    idp.set_down(false);
    t += 60_000;
    at(t);
    verify(&a, &token).expect("the provider answers again, and the token verifies");

    // Stale: past the key set's age, with the provider down again. The
    // refetch fails, the stale keys still verify, and within the backoff
    // nothing more is asked.
    idp.set_down(true);
    t += KEYS_MAX_AGE.as_millis() as u64 + 1;
    at(t);
    let before = idp.requests();
    verify(&a, &token).expect("a stale key set keeps verifying through an outage");
    assert_eq!(idp.requests(), before + 1, "the stale set is refetched once");
    at(t + 500);
    verify(&a, &token).expect("and within the backoff it verifies without asking");
    assert_eq!(idp.requests(), before + 1, "asked again inside the backoff");
}

/// A token refused while its provider backs off is told when to try again:
/// what is left of the backoff, measured from when the request that failed
/// ended, so a client that waits that long finds the provider asked again.
/// The key set's backoff and introspection's alike.
#[test]
fn a_token_refused_while_its_provider_backs_off_is_told_what_is_left_of_the_backoff() {
    let first = RETRY_FIRST.as_millis() as u64;
    let told = |refused: Option<AuthError>| match refused {
        Some(AuthError::ProviderUnavailable { retry_after_ms }) => retry_after_ms,
        other => panic!("refused as something else: {other:?}"),
    };
    let idp = MockIssuer::start();
    idp.set_down(true);
    let (a, clock) = clocked(&idp, |_| {});
    let at = |ms: u64| clock.store(ms, Ordering::Relaxed);
    let token = idp.token(&claims(&idp));
    assert_eq!(told(verify(&a, &token).err()), first, "the request that failed is told the whole backoff");
    at(400);
    assert_eq!(told(verify(&a, &token).err()), first - 400);
    at(first - 1);
    assert_eq!(told(verify(&a, &token).err()), 1);
    // Past it the provider is asked, fails again, and the next backoff is
    // twice as long.
    at(first);
    assert_eq!(told(verify(&a, &token).err()), 2 * first);
    assert_eq!(idp.requests(), 2, "asked once per backoff");

    let idp = MockIssuer::start();
    let (a, clock) = clocked(&idp, |s| {
        s.introspection = Some(Introspection {
            endpoint: format!("{}/introspect", idp.issuer()),
            client_id: "engram".into(),
            client_secret: Zeroizing::new("secret".into()),
            cache: Duration::from_secs(60),
        });
    });
    let at = |ms: u64| clock.store(ms, Ordering::Relaxed);
    let with_jti = |jti: &str| {
        let mut c = claims(&idp);
        c["jti"] = json!(jti);
        idp.token(&c)
    };
    verify(&a, &with_jti("live")).expect("active");
    idp.set_introspection_down(true);
    assert_eq!(told(verify(&a, &with_jti("first")).err()), first);
    at(250);
    assert_eq!(told(verify(&a, &with_jti("second")).err()), first - 250);
}

/// A key id the cached set does not hold forces a refetch at most once a
/// minute, and a refetch that fails spends the minute too. Until it is up
/// nothing fetches that key, however soon the backoff passes and even if the
/// provider is back, so a token refused meanwhile is told what is left of
/// the minute rather than the second, and a client that waits that long
/// finds the provider asked again. A key set that goes stale first is
/// refetched then, and the wait ends there instead.
#[test]
fn a_token_whose_unknown_key_forced_a_refetch_that_failed_is_told_when_the_next_may_be_made() {
    let (first, minute) = (RETRY_FIRST.as_millis() as u64, FORCED_REFETCH.as_millis() as u64);
    let told = |refused: Option<AuthError>| match refused {
        Some(AuthError::ProviderUnavailable { retry_after_ms }) => retry_after_ms,
        other => panic!("refused as something else: {other:?}"),
    };
    let unknown = |idp: &MockIssuer| {
        let mut h = Header::new(Algorithm::ES256);
        h.kid = Some("not-in-the-cached-set".into());
        idp.token_with(h, &claims(idp), None)
    };

    let idp = MockIssuer::start();
    let (a, clock) = clocked(&idp, |_| {});
    let at = |ms: u64| clock.store(ms, Ordering::Relaxed);
    verify(&a, &idp.token(&claims(&idp))).expect("verifies, and the key set is cached");
    let token = unknown(&idp);
    idp.set_down(true);
    let asked = idp.requests();
    assert_eq!(told(verify(&a, &token).err()), minute, "the refetch that failed spent the minute");
    assert_eq!(idp.requests(), asked + 1, "an unknown key id forces one refetch");
    at(1_500);
    assert_eq!(told(verify(&a, &token).err()), minute - 1_500, "past the backoff, inside the minute");
    idp.set_down(false);
    at(minute - 1);
    assert_eq!(told(verify(&a, &token).err()), 1, "the provider is back, and the minute is not up");
    assert_eq!(idp.requests(), asked + 1, "asked again before the minute was up");
    at(minute);
    assert_eq!(verify(&a, &token).err(), Some(AuthError::BadSignature), "asked, and its keys hold none for it");
    assert_eq!(idp.requests(), asked + 2, "not asked once the minute was up");

    // The cached set goes stale 30 s into the minute: it is refetched then,
    // whatever the ration, so the wait ends there.
    let idp = MockIssuer::start();
    let (a, clock) = clocked(&idp, |_| {});
    let at = |ms: u64| clock.store(ms, Ordering::Relaxed);
    verify(&a, &idp.token(&claims(&idp))).expect("verifies, and the key set is cached");
    let token = unknown(&idp);
    let stale = KEYS_MAX_AGE.as_millis() as u64;
    idp.set_down(true);
    at(stale - 30_000);
    assert_eq!(told(verify(&a, &token).err()), 30_000, "told when the set goes stale, inside the minute");
    at(stale - 28_500);
    assert_eq!(told(verify(&a, &token).err()), 28_500);
    let asked = idp.requests();
    at(stale);
    assert_eq!(told(verify(&a, &token).err()), 2 * first, "stale: refetched, failed, and backing off");
    assert_eq!(idp.requests(), asked + 1, "the stale set was not refetched when it went stale");
}

/// One key-set fetch is out at a time: while one waits on a provider that
/// takes the request and never answers, every other LOGON naming that
/// provider is refused at once as unavailable instead of waiting out the
/// request timeout beside it, and the provider is asked once — with room for
/// more requests at once than the LOGONs make, so it is the issuer's own
/// one fetch at a time that refuses them.
#[test]
fn one_key_set_fetch_is_out_at_a_time_and_the_rest_fail_fast() {
    let idp = MockIssuer::start();
    idp.set_blackholed(true);
    let a = Arc::new(oidc(&idp, |_| {}).with_requests_at_once(8));
    let token = idp.token(&claims(&idp));
    let (a2, t2) = (Arc::clone(&a), token.clone());
    let out = std::thread::spawn(move || verify(&a2, &t2));
    let deadline = Instant::now() + Duration::from_secs(10);
    while idp.held() == 0 {
        assert!(Instant::now() < deadline, "the provider never took the first request");
        std::thread::sleep(Duration::from_millis(10));
    }
    let started = Instant::now();
    let mut answers = Vec::new();
    for _ in 0..5 {
        answers.push(verify(&a, &token).err());
        if started.elapsed() > Duration::from_secs(1) {
            break;
        }
    }
    let waited = started.elapsed();
    assert!(waited < Duration::from_secs(1), "a LOGON waited {waited:?} on the fetch already out");
    assert_eq!(idp.requests(), 1, "the provider was asked again while a request to it was out");
    // No backoff runs while the one fetch is out, so each is told the short
    // wait instead.
    let retry_after_ms = RETRY_FIRST.as_millis() as u64;
    assert_eq!(answers, vec![Some(AuthError::ProviderUnavailable { retry_after_ms }); 5]);
    idp.set_blackholed(false);
    out.join().expect("joined").expect("the fetch that was out completes, and its LOGON verifies");
}

/// Introspection is asked per token, so it is not one request at a time —
/// but once it fails, no token's LOGON asks it again until the same backoff
/// has passed: each is refused at once as unavailable, still failing
/// closed. The endpoint answering again ends it.
#[test]
fn an_introspection_endpoint_that_failed_is_not_asked_again_until_its_backoff_passes() {
    let idp = MockIssuer::start();
    let (a, clock) = clocked(&idp, |s| {
        s.introspection = Some(Introspection {
            endpoint: format!("{}/introspect", idp.issuer()),
            client_id: "engram".into(),
            client_secret: Zeroizing::new("secret".into()),
            cache: Duration::from_secs(60),
        });
    });
    let at = |ms: u64| clock.store(ms, Ordering::Relaxed);
    let with_jti = |jti: &str| {
        let mut c = claims(&idp);
        c["jti"] = json!(jti);
        idp.token(&c)
    };
    verify(&a, &with_jti("live")).expect("active");
    idp.set_introspection_down(true);
    let before = idp.requests();
    let first = verify(&a, &with_jti("first")).err();
    assert_eq!(idp.requests(), before + 1);
    assert!(unavailable(&first), "refused, and as unavailable: {first:?}");
    for (ms, jti) in [(100, "second"), (500, "third"), (999, "fourth")] {
        at(ms);
        assert!(unavailable(&verify(&a, &with_jti(jti)).err()));
    }
    assert_eq!(idp.requests(), before + 1, "introspection was asked inside its backoff");
    idp.set_introspection_down(false);
    at(1_000);
    verify(&a, &with_jti("fifth")).expect("past the backoff it is asked, and answers");
    assert_eq!(idp.requests(), before + 2);
}

/// Waits, failing the test past ten seconds, until `done`.
fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// While introspection answers, every call goes out; once it has failed,
/// one at a time. A call that was already out when the first failure came
/// back is not the one the backoff then lets out, so when it ends — failed,
/// as a request that timed out does — it frees nothing: the call let out
/// after the backoff is still out, and no second call goes out beside it,
/// however long the clock has moved on.
#[test]
fn a_call_out_before_the_first_failure_does_not_free_the_one_its_backoff_lets_out() {
    let idp = MockIssuer::start();
    let (a, clock) = clocked(&idp, |s| {
        s.introspection = Some(Introspection {
            endpoint: format!("{}/introspect", idp.issuer()),
            client_id: "engram".into(),
            client_secret: Zeroizing::new("secret".into()),
            cache: Duration::from_secs(60),
        });
    });
    // Room for every call the test makes, so what refuses one is the
    // endpoint's own one call at a time.
    let a = Arc::new(a.with_requests_at_once(8));
    let at = |ms: u64| clock.store(ms, Ordering::Relaxed);
    let with_jti = |jti: &str| {
        let mut c = claims(&idp);
        c["jti"] = json!(jti);
        idp.token(&c)
    };
    let call = |token: String| {
        let a = Arc::clone(&a);
        std::thread::spawn(move || verify(&a, &token).err())
    };
    verify(&a, &with_jti("live")).expect("active");
    let before = idp.requests();
    idp.set_blackholed(true);

    // Out before anything failed, and held.
    let early = call(with_jti("early"));
    until("the provider holding the first call", || idp.held() == 1);
    // Out beside it, and refused: the first failure.
    idp.set_introspection_down(true);
    let failing = call(with_jti("failing"));
    until("the provider holding the second call", || idp.held() == 2);
    idp.release(2);
    assert!(unavailable(&failing.join().expect("joined")));
    // Past the backoff: the one call it lets out, held.
    at(1_000);
    let allowed = call(with_jti("allowed"));
    until("the provider holding the call the backoff let out", || idp.held() == 3);
    // The early call ends, failed.
    idp.release(1);
    assert!(unavailable(&early.join().expect("joined")));

    // Past every backoff, with the call it let out still out.
    at(60_000);
    let beside = call(with_jti("beside"));
    let deadline = Instant::now() + Duration::from_secs(2);
    while !beside.is_finished() && idp.held() == 3 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        idp.requests() - before,
        3,
        "a second call went out beside the one the backoff let out, once a call out before the first failure ended"
    );
    idp.set_blackholed(false);
    assert!(unavailable(&beside.join().expect("joined")), "refused at once");
    assert!(unavailable(&allowed.join().expect("joined")));
}

/// The settings of one stand-in provider, as [`oidc`] makes them.
fn settings(idp: &MockIssuer) -> IssuerSettings {
    IssuerSettings::zitadel(idp.issuer(), vec![AUD.to_string()])
}

/// A request to a provider holds the thread verifying its credential, and
/// those threads verify passwords and certificates too. So only so many
/// requests are out at once — to every provider together, one by default:
/// while one provider holds that one, a LOGON that needs another provider's
/// keys is refused at once as unavailable, and that provider is not asked.
/// With room for two, it is asked, and its token verifies.
#[test]
fn requests_to_every_provider_together_are_held_to_a_limit_at_once() {
    let (down, up) = (MockIssuer::start(), MockIssuer::start());
    down.set_blackholed(true);
    let both = || {
        OidcAuthenticator::new(
            vec![settings(&down), settings(&up)],
            &Trust::default(),
            Arc::new(|_: &str, _: &str| None),
        )
        .expect("configured")
    };
    let held_by = |a: &Arc<OidcAuthenticator>| {
        let (a, token) = (Arc::clone(a), down.token(&claims(&down)));
        std::thread::spawn(move || verify(&a, &token).is_ok())
    };

    let one = Arc::new(both());
    let out = held_by(&one);
    until("the first provider holding a request", || down.held() == 1);
    let started = Instant::now();
    assert!(unavailable(&verify(&one, &up.token(&claims(&up))).err()));
    let waited = started.elapsed();
    assert!(waited < Duration::from_secs(1), "a LOGON waited {waited:?} beside the request out");
    assert_eq!(up.requests(), 0, "a second request went out while the one allowed was");

    let two = Arc::new(both().with_requests_at_once(2));
    let out_too = held_by(&two);
    until("the first provider holding a second request", || down.held() == 2);
    verify(&two, &up.token(&claims(&up))).expect("with room for two, the other provider is asked");
    assert!(up.requests() > 0);
    down.set_blackholed(false);
    assert!(out.join().expect("joined"), "the request that was out completes, and its token verifies");
    assert!(out_too.join().expect("joined"));
}

/// A provider that answers every introspection call, each one slowly, never
/// failed, so it was never backed off: its calls held the threads verifying
/// credentials one after another. An answer that took longer than
/// `SLOW_ANSWER` is still the answer, and counts as a failure: the next
/// LOGON is refused at once as unavailable, and the endpoint is asked again
/// only once the backoff — measured from when the slow answer came — has
/// passed.
#[test]
fn a_slow_introspection_answer_backs_off_as_a_failure_does() {
    let idp = MockIssuer::start();
    let a = oidc(&idp, |s| {
        s.introspection = Some(Introspection {
            endpoint: format!("{}/introspect", idp.issuer()),
            client_id: "engram".into(),
            client_secret: Zeroizing::new("secret".into()),
            cache: Duration::from_secs(60),
        });
    });
    let with_jti = |jti: &str| {
        let mut c = claims(&idp);
        c["jti"] = json!(jti);
        idp.token(&c)
    };
    verify(&a, &with_jti("warm")).expect("active");
    let before = idp.requests();
    idp.set_delay(SLOW_ANSWER + Duration::from_millis(200));
    verify(&a, &with_jti("slow")).expect("a slow answer is still the answer");
    assert_eq!(idp.requests(), before + 1);
    idp.set_delay(Duration::ZERO);
    assert!(unavailable(&verify(&a, &with_jti("next")).err()));
    assert_eq!(idp.requests(), before + 1, "asked again at once after an answer slower than SLOW_ANSWER");
    std::thread::sleep(RETRY_FIRST + Duration::from_millis(100));
    verify(&a, &with_jti("later")).expect("past the backoff it is asked, and answers");
    assert_eq!(idp.requests(), before + 2);
}
