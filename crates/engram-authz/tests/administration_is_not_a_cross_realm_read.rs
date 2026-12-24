//! Administration is not a skeleton key (security milestone §4.4, §4.7): the
//! built-in roles are separated by duty, none of them reads tenant data, and
//! no grant — to them or on the server scope — can make one.

use std::collections::BTreeSet;

use engram_authz::{
    Action, AdminRight, AuthMethod, BuiltinRole, Effect, Grant, GrantError, PolicyError,
    PolicySnapshot, Principal, PrincipalParts, Resource, SYSTEM_REALM, SessionPolicy,
};
use engram_key::{Namespace, Realm};

fn admin(roles: &[&str], realms: &[Realm]) -> Principal {
    Principal::new(PrincipalParts {
        subject: "root".into(),
        issuer: "local".into(),
        realms: realms.iter().copied().collect(),
        roles: roles.iter().map(|r| r.to_string()).collect(),
        authenticated_at_ms: 0,
        method: Some(AuthMethod::Local),
        strong: true,
        ..PrincipalParts::default()
    })
}

const TENANT: Realm = Realm(7);

#[test]
fn an_admin_cannot_read_another_realms_data_however_it_is_granted() {
    let every = [
        "server_admin",
        "security_admin",
        "key_admin",
        "auditor",
        "tenant_admin:7",
    ];
    // Every built-in at once, in the tenant's own realm.
    let pol = SessionPolicy::compile(&admin(&every, &[TENANT]), &PolicySnapshot::new(), 1)
        .expect("compiles");
    for action in [Action::Read, Action::Write, Action::Traverse, Action::Decrypt] {
        for r in [
            Resource::Realm(TENANT),
            Resource::Namespace(TENANT, Namespace(1)),
            Resource::Label {
                realm: TENANT,
                ns: Namespace(1),
                label: "Person".into(),
            },
        ] {
            assert!(!pol.may(action, &r), "{action:?} on {r:?}");
        }
    }
    assert!(!pol.may_read_ns(TENANT, Namespace(1)));

    // No grant reads every realm: the server scope takes no data action...
    for a in [Action::Read, Action::Write, Action::Traverse, Action::Delete, Action::SchemaWrite] {
        assert_eq!(
            Grant::new("server_admin", Effect::Allow, a, Resource::Server).err(),
            Some(GrantError::DataOnServer(a))
        );
    }
    // ...and a built-in role takes no data grant anywhere.
    let mut s = PolicySnapshot::new();
    for role in every {
        let g = Grant::new(role, Effect::Allow, Action::Read, Resource::Realm(TENANT)).expect("g");
        assert_eq!(
            s.grant(g),
            Err(PolicyError::DataGrantToBuiltin(role.into())),
            "{role}"
        );
    }
    // And the server scope covers no realm resource, whatever it is asked.
    assert!(!Resource::Server.covers(&Resource::Realm(TENANT)));
    assert!(!Resource::Server.covers(&Resource::Namespace(TENANT, Namespace(1))));
}

#[test]
fn the_built_in_roles_are_separated_by_duty() {
    use AdminRight::*;
    let security = [ManageRoles, ManageGrants, ManageOrgBindings, RevokeSubjects];
    let keys = [ManageKeys, BindCustodian];
    let roles = [
        BuiltinRole::ServerAdmin,
        BuiltinRole::SecurityAdmin,
        BuiltinRole::KeyAdmin,
        BuiltinRole::TenantAdmin(TENANT),
        BuiltinRole::Auditor,
    ];
    for r in roles {
        let rights = r.rights();
        let holds = |set: &[AdminRight]| set.iter().any(|x| rights.contains(x));
        assert!(
            !(holds(&security) && holds(&keys)),
            "{r:?} both grants privileges and holds keys"
        );
        assert_eq!(BuiltinRole::parse(&r.name()), Some(r), "{r:?} round-trips its name");
    }
    assert!(BuiltinRole::KeyAdmin.rights().iter().all(|x| keys.contains(x)));
    assert!(!BuiltinRole::SecurityAdmin.rights().contains(&ManageKeys));
    assert!(!BuiltinRole::ServerAdmin.rights().contains(&ManageGrants));
    assert_eq!(
        BuiltinRole::Auditor.rights(),
        [ReadAudit, ShowPrivileges].into_iter().collect::<BTreeSet<_>>()
    );
    // A tenant administrator's rights are its realm's and no other's.
    assert!(
        BuiltinRole::TenantAdmin(TENANT)
            .rights()
            .iter()
            .all(|x| matches!(x, TenantRoles(r) | TenantGrants(r) | TenantSchema(r) if *r == TENANT))
    );
}

#[test]
fn a_tenant_admin_of_one_realm_holds_nothing_in_another() {
    // Claimed by a token for realm 7, presented by a principal of realm 9.
    let pol = SessionPolicy::compile(
        &admin(&["tenant_admin:7"], &[Realm(9)]),
        &PolicySnapshot::new(),
        1,
    )
    .expect("compiles");
    assert!(pol.rights().is_empty(), "{:?}", pol.rights());
}

#[test]
fn a_declared_role_cannot_take_a_built_in_name_and_grants_are_validated_by_kind() {
    let mut s = PolicySnapshot::new();
    for name in ["server_admin", "auditor", "tenant_admin:3", "tenant_admin"] {
        assert!(s.declare_role(name, None).is_err(), "{name}");
    }
    assert!(Grant::new("r", Effect::Allow, Action::Admin, Resource::Realm(TENANT)).is_err());
    assert!(Grant::new("r", Effect::Allow, Action::Decrypt, Resource::Realm(TENANT)).is_err());
    assert!(Grant::new("r", Effect::Allow, Action::Read, Resource::Procedure("x".into())).is_err());
    assert!(Grant::new("r", Effect::Allow, Action::Execute, Resource::Procedure("x".into())).is_ok());
    assert!(Grant::new("r", Effect::Allow, Action::Trace, Resource::Server).is_ok());
}

/// A shared namespace's data is no tenant's (remediation plan M13): a session
/// holding a server role still reads one it is granted, and takes no tenant's
/// data from the same role.
#[test]
fn a_server_administrator_reads_a_shared_namespace_it_is_granted_and_no_tenants_data() {
    let shared = Resource::Namespace(SYSTEM_REALM, Namespace(5));
    let mut s = PolicySnapshot::new();
    s.declare_role("library", None).expect("a role of the server");
    for on in [shared.clone(), Resource::Realm(TENANT)] {
        let g = Grant::new("library", Effect::Allow, Action::Read, on).expect("a grant");
        s.grant(g).expect("granted");
    }
    for server_role in ["server_admin", "security_admin", "key_admin", "auditor"] {
        let pol = SessionPolicy::compile(&admin(&[server_role, "library"], &[TENANT]), &s, 1).expect("compiles");
        assert!(pol.may(Action::Read, &shared), "{server_role} lost its read of a shared namespace");
        assert!(!pol.may(Action::Read, &Resource::Realm(TENANT)), "{server_role} read a tenant's data");
    }
    // Without a server role, the same role reads both.
    let pol = SessionPolicy::compile(&admin(&["library"], &[TENANT]), &s, 1).expect("compiles");
    assert!(pol.may(Action::Read, &shared));
    assert!(pol.may(Action::Read, &Resource::Realm(TENANT)));
}
