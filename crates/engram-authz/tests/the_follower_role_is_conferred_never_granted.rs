//! The platform's write follower replays committed writes into one realm
//! exactly once, and the right to name a replay's position
//! (`FollowerReplay(realm)`) is the reserved built-in role `follower:<realm>`.
//!
//! A session that held it could mark a write applied without applying it, so
//! it is conferred only where the operator or the identity provider says so:
//! an account's roles or a token's role key, for a principal of that realm.
//! No statement confers it — no declared role can take its name, no binding of
//! it is written or honoured — and it carries no data right: the follower's
//! statements are held to its other roles' grants, as anyone's are.

use engram_authz::{
    Action, AdminRight, AuthMethod, BuiltinRole, Effect, Grant, PolicyError, PolicySnapshot, Principal,
    PrincipalParts, Resource, SessionPolicy,
};
use engram_key::{Namespace, Realm};

const R: Realm = Realm(7);

fn principal(roles: &[&str], realms: &[Realm]) -> Principal {
    Principal::new(PrincipalParts {
        subject: "fern".into(),
        issuer: "local".into(),
        realms: realms.iter().copied().collect(),
        roles: roles.iter().map(|r| r.to_string()).collect(),
        authenticated_at_ms: 0,
        method: Some(AuthMethod::Local),
        strong: true,
        ..PrincipalParts::default()
    })
}

#[test]
fn the_role_is_a_realms_and_carries_the_replay_right_alone() {
    let b = BuiltinRole::parse("follower:7").expect("a built-in role");
    assert_eq!(b, BuiltinRole::Follower(R));
    assert_eq!(b.name(), "follower:7");
    assert_eq!(b.realm(), Some(R));
    assert_eq!(b.rights().into_iter().collect::<Vec<_>>(), vec![AdminRight::FollowerReplay(R)]);
    assert_eq!(BuiltinRole::parse("follower:x"), None);
    assert_eq!(BuiltinRole::parse("follower"), None);
}

#[test]
fn an_account_of_the_realm_holding_it_may_replay_there_and_nowhere_else() {
    let pol = SessionPolicy::compile(&principal(&["follower:7"], &[R]), &PolicySnapshot::new(), 1).expect("compiles");
    assert!(pol.may_replay(R));
    assert!(!pol.may_replay(Realm(8)));
    // Another realm's follower role is not honoured: a token cannot carry it
    // across tenants.
    let elsewhere =
        SessionPolicy::compile(&principal(&["follower:7"], &[Realm(8)]), &PolicySnapshot::new(), 1).expect("compiles");
    assert!(!elsewhere.may_replay(R));
    assert!(!elsewhere.may_replay(Realm(8)));
}

#[test]
fn nothing_else_confers_it() {
    let every = ["server_admin", "security_admin", "key_admin", "auditor", "tenant_admin:7"];
    let pol = SessionPolicy::compile(&principal(&every, &[R]), &PolicySnapshot::new(), 1).expect("compiles");
    assert!(!pol.may_replay(R), "no other built-in role carries the replay right");
}

#[test]
fn no_statement_can_confer_it() {
    let mut s = PolicySnapshot::new();
    // No declared role takes its name, in the server or in a realm.
    for (name, realm) in [("follower:7", None), ("follower:7", Some(R)), ("follower:x", Some(R))] {
        assert_eq!(s.declare_role(name, realm), Err(PolicyError::ReservedName(name.into())), "{name}");
    }
    // A role of another name is still the tenant's to declare.
    assert_eq!(s.declare_role("follower", Some(R)), Ok(()));
    // No binding of it is written...
    assert_eq!(s.bind("local", "fern", "follower:7"), Err(PolicyError::ReservedName("follower:7".into())));
    assert_eq!(
        s.bind_in("local", "fern", Some(R), "follower:7"),
        Err(PolicyError::ReservedName("follower:7".into()))
    );
    // ...so a principal of the realm without it in its own roles may not replay.
    let pol = SessionPolicy::compile(&principal(&[], &[R]), &s, 1).expect("compiles");
    assert!(!pol.may_replay(R));
}

#[test]
fn it_carries_no_data_and_takes_none_from_a_grant() {
    let ns = Namespace(1);
    // Alone, it reads nothing.
    let pol = SessionPolicy::compile(&principal(&["follower:7"], &[R]), &PolicySnapshot::new(), 1).expect("compiles");
    assert!(!pol.may_read_ns(R, ns));
    assert!(!pol.may(Action::Write, &Resource::Realm(R)));
    // A grant of data to it is refused, as to any built-in role.
    let mut s = PolicySnapshot::new();
    let g = Grant::new("follower:7", Effect::Allow, Action::Write, Resource::Realm(R)).expect("grant");
    assert_eq!(s.grant(g), Err(PolicyError::DataGrantToBuiltin("follower:7".into())));
    // Beside a data role of the realm, the session writes by that role's grant:
    // the follower role is no server role, so it takes nothing away either.
    s.declare_role("writer", Some(R)).expect("declare");
    s.grant(Grant::new("writer", Effect::Allow, Action::Write, Resource::Realm(R)).expect("grant")).expect("grant");
    let both = SessionPolicy::compile(&principal(&["writer", "follower:7"], &[R]), &s, 1).expect("compiles");
    assert!(both.may_replay(R));
    assert!(both.may(Action::Write, &Resource::Realm(R)));
}
