//! Revocation has a stated bound (security milestone §4.3, §4.4): a policy is
//! revalidated at every statement boundary, so a revoked subject, an expired
//! token, a time-boxed grant and a catalogue change all bite at the NEXT
//! statement.

use engram_authz::{
    Action, AuthMethod, CompileError, Effect, Grant, PolicySnapshot, Principal, PrincipalParts,
    Resource, SessionPolicy, Validity,
};
use engram_key::{Namespace, Realm};

const R: Realm = Realm(3);

fn alice(authenticated_at_ms: u64, expires_at_ms: Option<u64>) -> Principal {
    Principal::new(PrincipalParts {
        subject: "alice".into(),
        issuer: "https://idp.example".into(),
        realms: [R].into_iter().collect(),
        roles: ["contractor".to_string()].into_iter().collect(),
        authenticated_at_ms,
        expires_at_ms,
        method: Some(AuthMethod::Oidc),
        ..PrincipalParts::default()
    })
}

fn catalogue(valid_until: Option<u64>) -> PolicySnapshot {
    let mut s = PolicySnapshot::new();
    s.declare_role("contractor", Some(R)).expect("role");
    let g = Grant::new("contractor", Effect::Allow, Action::Read, Resource::Realm(R)).expect("g");
    s.grant(match valid_until {
        Some(u) => g.valid_until(u),
        None => g,
    })
    .expect("grant");
    s
}

#[test]
fn a_time_boxed_grant_stops_working_at_its_expiry() {
    let s = catalogue(Some(10_000));
    let p = alice(0, None);
    let before = SessionPolicy::compile(&p, &s, 9_999).expect("compiles");
    assert!(before.may(Action::Read, &Resource::Namespace(R, Namespace(1))));
    assert_eq!(before.revalidate(&s, 9_999), Validity::Current);
    assert_eq!(
        before.revalidate(&s, 10_000),
        Validity::Recompile,
        "the next statement after the expiry recompiles"
    );
    let after = SessionPolicy::compile(&p, &s, 10_000).expect("compiles");
    assert!(
        !after.may(Action::Read, &Resource::Namespace(R, Namespace(1))),
        "and the recompiled policy has no grant"
    );
}

#[test]
fn a_revoked_subject_is_refused_on_its_next_statement_on_every_session() {
    let mut s = catalogue(None);
    let first = SessionPolicy::compile(&alice(100, None), &s, 150).expect("compiles");
    let second = SessionPolicy::compile(&alice(120, None), &s, 150).expect("compiles");
    s.revoke_sessions("https://idp.example", "alice", 200);
    assert_eq!(first.revalidate(&s, 201), Validity::Revoked);
    assert_eq!(second.revalidate(&s, 201), Validity::Revoked);
    assert_eq!(
        SessionPolicy::compile(&alice(150, None), &s, 201).err(),
        Some(CompileError::Revoked),
        "a token issued before the revocation cannot start a new session either"
    );
    // A fresh authentication AFTER the revocation is a new session.
    assert!(SessionPolicy::compile(&alice(250, None), &s, 260).is_ok());
    // Another subject is untouched.
    let bob = Principal::new(PrincipalParts {
        subject: "bob".into(),
        issuer: "https://idp.example".into(),
        realms: [R].into_iter().collect(),
        authenticated_at_ms: 100,
        ..PrincipalParts::default()
    });
    let bobs = SessionPolicy::compile(&bob, &catalogue(None), 150).expect("compiles");
    assert_ne!(bobs.revalidate(&s, 201), Validity::Revoked);
}

#[test]
fn an_expired_token_cannot_start_a_statement() {
    let s = catalogue(None);
    let p = alice(0, Some(5_000));
    let pol = SessionPolicy::compile(&p, &s, 4_000).expect("compiles");
    assert_eq!(pol.revalidate(&s, 4_999), Validity::Current);
    assert_eq!(pol.revalidate(&s, 5_000), Validity::Expired);
    assert_eq!(
        SessionPolicy::compile(&p, &s, 5_000).err(),
        Some(CompileError::Expired)
    );
}

#[test]
fn a_catalogue_change_is_seen_at_the_next_statement_and_never_in_the_middle_of_one() {
    let mut s = catalogue(None);
    let pol = SessionPolicy::compile(&alice(0, None), &s, 1).expect("compiles");
    let g = Grant::new("contractor", Effect::Allow, Action::Read, Resource::Realm(R)).expect("g");
    assert_eq!(s.revoke(&g), 1);
    // The compiled policy is a value: it does not change under a statement...
    assert!(pol.may(Action::Read, &Resource::Realm(R)));
    // ...and the boundary check sees the new epoch.
    assert_eq!(pol.revalidate(&s, 2), Validity::Recompile);
    let fresh = SessionPolicy::compile(&alice(0, None), &s, 2).expect("compiles");
    assert!(!fresh.may(Action::Read, &Resource::Realm(R)));
}
