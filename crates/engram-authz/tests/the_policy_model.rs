//! The authorization model (security milestone §4.4): absence is a denial, a
//! deny beats every allow, a deny on a missing attribute applies, and a role
//! cannot be carried across realms.

use std::collections::{BTreeMap, BTreeSet};

use engram_authz::{
    Action, AttrPredicate, AuthMethod, CompileError, Decision, Denial, Effect, Grant, LabelAccess, PolicySnapshot,
    Principal, PrincipalParts, PropFilter, Resource, SessionPolicy,
};
use engram_key::{Namespace, Realm};

const HR: Realm = Realm(7);
const OTHER: Realm = Realm(9);
const G: Namespace = Namespace(1);

fn who(roles: &[&str], realms: &[Realm], attrs: &[(&str, &[&str])]) -> Principal {
    Principal::new(PrincipalParts {
        subject: "alice".into(),
        issuer: "https://idp.example".into(),
        realms: realms.iter().copied().collect(),
        org: None,
        roles: roles.iter().map(|r| r.to_string()).collect(),
        attrs: attrs
            .iter()
            .map(|(k, vs)| (k.to_string(), vs.iter().map(|v| v.to_string()).collect()))
            .collect::<BTreeMap<_, BTreeSet<_>>>(),
        authenticated_at_ms: 1_000,
        issued_at_unknown: false,
        expires_at_ms: None,
        method: Some(AuthMethod::Oidc),
        strong: false,
        metadata_not_taken: 0,
    })
}

fn prop(p: &str) -> Resource {
    Resource::Property {
        realm: HR,
        ns: G,
        property: p.into(),
    }
}

fn label(l: &str) -> Resource {
    Resource::Label {
        realm: HR,
        ns: G,
        label: l.into(),
    }
}

fn snapshot(grants: Vec<Grant>) -> PolicySnapshot {
    let mut s = PolicySnapshot::new();
    s.declare_role("analyst", Some(HR)).expect("role");
    s.declare_role("reader", None).expect("role");
    for g in grants {
        s.grant(g).expect("grant");
    }
    s
}

fn compile(p: &Principal, s: &PolicySnapshot) -> SessionPolicy {
    SessionPolicy::compile(p, s, 2_000).expect("compiles")
}

#[test]
fn absence_is_a_denial() {
    let s = snapshot(vec![]);
    let pol = compile(&who(&["analyst"], &[HR], &[]), &s);
    for r in [
        Resource::Realm(HR),
        Resource::Namespace(HR, G),
        label("Person"),
        prop("salary"),
    ] {
        assert_eq!(pol.decide(Action::Read, &r), Decision::Deny(Denial::NoGrant), "{r:?}");
    }
    assert_eq!(pol.labels(HR, G), LabelAccess::Nothing);
    assert!(!pol.may_read_ns(HR, G));
}

#[test]
fn a_realm_grant_reads_everything_in_the_realm_and_nothing_outside_it() {
    let s = snapshot(vec![
        Grant::new("analyst", Effect::Allow, Action::Read, Resource::Realm(HR)).expect("grant"),
    ]);
    let pol = compile(&who(&["analyst"], &[HR], &[]), &s);
    assert!(pol.may(Action::Read, &Resource::Namespace(HR, G)));
    assert!(pol.may(Action::Read, &label("Person")));
    assert!(pol.may(Action::Traverse, &label("Person")), "Read implies Traverse");
    assert!(!pol.may(Action::Write, &label("Person")), "Read does not imply Write");
    assert_eq!(pol.prop_filter(HR, G), PropFilter::All, "nothing denied: the fast path");
    assert_eq!(pol.labels(HR, G), LabelAccess::AllExcept(BTreeSet::new()));
    assert_eq!(
        pol.decide(Action::Read, &Resource::Namespace(OTHER, G)),
        Decision::Deny(Denial::OutsideRealms)
    );
}

#[test]
fn an_explicit_deny_beats_every_allow() {
    let s = snapshot(vec![
        Grant::new("analyst", Effect::Allow, Action::Read, Resource::Realm(HR)).expect("allow"),
        Grant::new("reader", Effect::Allow, Action::Read, prop("salary")).expect("allow"),
        Grant::new("analyst", Effect::Deny, Action::Read, prop("salary")).expect("deny"),
        Grant::new("analyst", Effect::Deny, Action::Read, label("Secret")).expect("deny"),
    ]);
    // Held together: the deny through one role beats the allow through another.
    let pol = compile(&who(&["analyst", "reader"], &[HR], &[]), &s);
    assert_eq!(
        pol.decide(Action::Read, &prop("salary")),
        Decision::Deny(Denial::ExplicitDeny {
            role: "analyst".into()
        })
    );
    assert!(pol.may(Action::Read, &prop("name")));
    assert_eq!(
        pol.prop_filter(HR, G),
        PropFilter::Deny(["salary".to_string()].into_iter().collect())
    );
    assert_eq!(
        pol.labels(HR, G),
        LabelAccess::AllExcept(["Secret".to_string()].into_iter().collect())
    );
}

#[test]
fn a_label_grant_alone_reads_only_that_label() {
    let s = snapshot(vec![
        Grant::new("analyst", Effect::Allow, Action::Read, label("Person")).expect("grant"),
    ]);
    let pol = compile(&who(&["analyst"], &[HR], &[]), &s);
    assert_eq!(
        pol.labels(HR, G),
        LabelAccess::Only(["Person".to_string()].into_iter().collect())
    );
    assert!(pol.may_read_ns(HR, G));
    assert!(!pol.may(Action::Read, &label("Invoice")));
}

/// ALLOW needs the condition TRUE; DENY applies when it is true or cannot be
/// decided — so a principal lacking the attribute cannot slip out from under
/// a deny, and does not get the allow either. Asked of the grant, the
/// evaluator a later release switches on: a session's policy does not
/// evaluate a condition yet (the test below).
#[test]
fn a_deny_on_a_missing_attribute_applies_and_an_allow_does_not() {
    let eq = |k: &str, v: &str| AttrPredicate::Eq(k.into(), v.into());
    let allow = Grant::new("analyst", Effect::Allow, Action::Read, Resource::Realm(HR))
        .expect("allow")
        .when(vec![eq("dept", "hr")])
        .expect("cond");
    let deny = Grant::new("analyst", Effect::Deny, Action::Read, prop("salary"))
        .expect("deny")
        .when(vec![AttrPredicate::NotEq("clearance".into(), "high".into())])
        .expect("cond");
    let at = 2_000;
    let cleared = who(&["analyst"], &[HR], &[("dept", &["hr"]), ("clearance", &["high"])]);
    assert!(allow.applies_to(&cleared, at));
    assert!(!deny.applies_to(&cleared, at), "the deny's condition is false");

    let uncleared = who(&["analyst"], &[HR], &[("dept", &["hr"]), ("clearance", &["low"])]);
    assert!(deny.applies_to(&uncleared, at));

    let missing = who(&["analyst"], &[HR], &[("dept", &["hr"])]);
    assert!(
        deny.applies_to(&missing, at),
        "no clearance attribute: the deny cannot be decided, so it applies"
    );
    assert!(allow.applies_to(&missing, at));

    let no_dept = who(&["analyst"], &[HR], &[]);
    assert!(
        !allow.applies_to(&no_dept, at),
        "no dept attribute: the allow cannot be decided, so it does not apply"
    );

    let two_depts = who(&["analyst"], &[HR], &[("dept", &["hr", "sales"])]);
    assert!(
        !allow.applies_to(&two_depts, at),
        "a multi-valued attribute is not a single value equal to anything"
    );
}

/// A session's policy evaluates a grant's condition on the principal's whole
/// attributes (decision D16). A conditioned allow grants what it names to a
/// principal it matches and nothing to one it does not; a conditioned deny
/// forbids a principal it matches, and one it cannot decide, and spares one
/// it decides against. A principal whose attributes were past their bounds
/// compiles no policy at all, so no term is decided on part of an attribute.
#[test]
fn a_conditioned_grant_is_decided_on_the_principals_whole_attributes() {
    let s = snapshot(vec![
        Grant::new("analyst", Effect::Allow, Action::Read, Resource::Realm(HR))
            .expect("allow")
            .when(vec![AttrPredicate::Eq("dept".into(), "hr".into())])
            .expect("cond"),
        Grant::new("reader", Effect::Allow, Action::Read, Resource::Realm(HR)).expect("allow"),
        Grant::new("reader", Effect::Deny, Action::Read, prop("salary"))
            .expect("deny")
            .when(vec![AttrPredicate::Eq("clearance".into(), "low".into())])
            .expect("cond"),
    ]);
    let matching = compile(&who(&["analyst"], &[HR], &[("dept", &["hr"])]), &s);
    assert!(matching.may(Action::Read, &Resource::Realm(HR)), "the allow's condition holds, and it grants");
    let other = compile(&who(&["analyst"], &[HR], &[("dept", &["sales"])]), &s);
    assert_eq!(
        other.decide(Action::Read, &Resource::Realm(HR)),
        Decision::Deny(Denial::NoGrant),
        "the allow's condition does not hold, and it grants nothing"
    );
    let cleared = compile(&who(&["reader"], &[HR], &[("clearance", &["high"])]), &s);
    assert!(cleared.may(Action::Read, &prop("salary")), "the deny's condition is false, and it spares");
    let low = compile(&who(&["reader"], &[HR], &[("clearance", &["low"])]), &s);
    assert_eq!(
        low.decide(Action::Read, &prop("salary")),
        Decision::Deny(Denial::ExplicitDeny { role: "reader".into() }),
        "the deny's condition holds, and it forbids"
    );
    let unknown = compile(&who(&["reader"], &[HR], &[]), &s);
    assert!(!unknown.may(Action::Read, &prop("salary")), "undecided: the deny applies");
    assert!(unknown.may(Action::Read, &prop("name")), "and the unconditioned allow still reads");
    assert!(s.grants().iter().all(|g| g.unenforced().is_none()), "a condition is enforced as its pair is");

    // Past its bounds: cut to fit, so no policy compiles for it.
    let values: Vec<String> = (0..engram_authz::identity::MAX_ATTR_VALUES + 1).map(|i| format!("v{i}")).collect();
    let values: Vec<&str> = values.iter().map(String::as_str).collect();
    let wide = who(&["analyst"], &[HR], &[("dept", &["hr"]), ("groups", &values)]);
    assert!(wide.attrs_over_bounds());
    assert_eq!(SessionPolicy::compile(&wide, &s, 1_000).err(), Some(CompileError::AttributesOverBounds));
    let long = "x".repeat(engram_authz::identity::MAX_ATTR_BYTES + 1);
    let two = who(&["analyst"], &[HR], &[("dept", &["hr", &long])]);
    assert!(two.attrs_over_bounds(), "a value dropped for its length would leave one of two");
    assert_eq!(SessionPolicy::compile(&two, &s, 1_000).err(), Some(CompileError::AttributesOverBounds));
    let fits = who(&["analyst"], &[HR], &[("dept", &["hr"]), ("groups", &values[..values.len() - 1])]);
    assert!(!fits.attrs_over_bounds());
    assert!(compile(&fits, &s).may(Action::Read, &Resource::Realm(HR)));
}

/// Asked of the grant, as `a_deny_on_a_missing_attribute_applies_and_an_allow_does_not` is.
#[test]
fn has_all_and_in_are_the_rest_of_the_closed_grammar() {
    let set = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<BTreeSet<_>>();
    let g = Grant::new("analyst", Effect::Allow, Action::Read, label("Case"))
        .expect("g")
        .when(vec![
            AttrPredicate::In("region".into(), set(&["eu", "uk"])),
            AttrPredicate::HasAll("training".into(), set(&["gdpr", "privacy"])),
        ])
        .expect("cond");
    let at = 2_000;
    let ok = who(&["analyst"], &[HR], &[("region", &["eu"]), ("training", &["gdpr", "privacy", "x"])]);
    assert!(g.applies_to(&ok, at));
    let wrong_region = who(&["analyst"], &[HR], &[("region", &["us"]), ("training", &["gdpr", "privacy"])]);
    assert!(!g.applies_to(&wrong_region, at));
    let half_trained = who(&["analyst"], &[HR], &[("region", &["eu"]), ("training", &["gdpr"])]);
    assert!(!g.applies_to(&half_trained, at));
    let too_big = Grant::new("analyst", Effect::Allow, Action::Read, label("X"))
        .expect("g")
        .when(vec![AttrPredicate::Eq("a".into(), "b".into()); 17]);
    assert!(too_big.is_err(), "the grammar is bounded in size too");
}

/// A realm-confined role counts only for a principal of that realm: a token
/// cannot carry `analyst` of realm 7 into a session of realm 9.
#[test]
fn a_role_confined_to_a_realm_is_not_honoured_for_a_principal_outside_it() {
    let s = snapshot(vec![
        Grant::new("analyst", Effect::Allow, Action::Read, Resource::Realm(HR)).expect("grant"),
    ]);
    let outsider = compile(&who(&["analyst"], &[OTHER], &[]), &s);
    assert!(outsider.roles().is_empty(), "{:?}", outsider.roles());
    assert!(!outsider.may(Action::Read, &Resource::Realm(HR)));
    // And a confined role cannot be granted outside its realm at all.
    let mut s = snapshot(vec![]);
    assert!(
        s.grant(Grant::new("analyst", Effect::Allow, Action::Read, Resource::Realm(OTHER)).expect("g"))
            .is_err()
    );
}

/// A single sign-on principal belongs to the realm its organisation is bound
/// to in the catalogue a policy compiles from, not the one its authenticator
/// found at LOGON (remediation plan M5): unbound, it belongs to none and its
/// realm's roles lapse; rebound elsewhere, it belongs there. Every other
/// principal keeps the realms it authenticated with.
#[test]
fn an_organisations_binding_decides_its_principals_realm_at_every_compile() {
    let member = Principal::new(PrincipalParts {
        subject: "alice".into(),
        issuer: "https://idp.example".into(),
        realms: [HR].into_iter().collect(),
        org: Some("org-hr".into()),
        roles: ["analyst".to_string()].into_iter().collect(),
        authenticated_at_ms: 1_000,
        method: Some(AuthMethod::Oidc),
        ..PrincipalParts::default()
    });
    let mut s = snapshot(vec![
        Grant::new("analyst", Effect::Allow, Action::Read, Resource::Realm(HR)).expect("grant"),
    ]);
    s.bind_org("https://idp.example", "org-hr", HR).expect("bind");
    let bound = compile(&member, &s);
    assert_eq!(bound.realms().iter().copied().collect::<Vec<_>>(), vec![HR]);
    assert!(bound.may(Action::Read, &Resource::Realm(HR)));

    assert!(s.unbind_org("https://idp.example", "org-hr"));
    let unbound = compile(&member, &s);
    assert!(unbound.realms().is_empty(), "unbound, it belongs to no realm: {:?}", unbound.realms());
    assert!(unbound.roles().is_empty(), "a role confined to the realm it left lapses: {:?}", unbound.roles());
    assert!(!unbound.may(Action::Read, &Resource::Realm(HR)));

    s.bind_org("", "org-hr", OTHER).expect("bind for every issuer");
    let moved = compile(&member, &s);
    assert_eq!(moved.realms().iter().copied().collect::<Vec<_>>(), vec![OTHER], "rebound, it belongs there");
    assert!(!moved.may(Action::Read, &Resource::Realm(HR)));

    // An account's realms are its own, whatever any organisation's binding.
    let account = who(&["analyst"], &[HR], &[]);
    assert_eq!(compile(&account, &s).realms().iter().copied().collect::<Vec<_>>(), vec![HR]);
}

#[test]
fn the_access_review_names_every_grant_and_subject_that_reaches_a_property() {
    let mut s = snapshot(vec![
        Grant::new("analyst", Effect::Allow, Action::Read, Resource::Realm(HR))
            .expect("g")
            .granted_by("tenant_admin:7/bob"),
        Grant::new("analyst", Effect::Deny, Action::Read, prop("salary")).expect("g"),
        Grant::new("reader", Effect::Allow, Action::Read, label("Person")).expect("g"),
    ]);
    s.bind("https://idp.example", "alice", "analyst").expect("bind");
    s.bind("https://idp.example", "carol", "analyst").expect("bind");
    let review = s.who_may(Action::Read, &prop("salary"));
    assert_eq!(review.len(), 2, "the realm allow and the property deny; not the label grant");
    let (realm_grant, subjects) = &review[0];
    assert_eq!(realm_grant.provenance(), "tenant_admin:7/bob");
    assert_eq!(subjects.len(), 2);
}
