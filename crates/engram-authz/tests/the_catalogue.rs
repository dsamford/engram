//! The security catalogue (security milestone §4.6–§4.7): the rows
//! administrative statements persist, what the policy does with each, the
//! shred as a policy fact, dual control's rule that two people act, and the
//! one-shot bootstrap token.

use std::collections::BTreeSet;

use engram_authz::{
    Action, ApprovalError, AttrPredicate, AuthMethod, Authenticator, BOOTSTRAP_PRINCIPAL,
    BootstrapAuthenticator, CATALOGUE_KINDS, CatalogueError, CatalogueRow, ColumnPhase, Credentials, Denial,
    Effect, Grant, PendingRequest, PolicyError, PolicySnapshot, Principal, PrincipalParts,
    RequestOp, ResealPhase, Resource, SessionPolicy, Validity,
};
use engram_crypto::SystemKeyRng;
use engram_key::{Kind, Namespace, Realm};

const R: Realm = Realm(7);
const NS: Namespace = Namespace(1);

fn person(subject: &str, issuer: &str, realms: &[Realm], roles: &[&str]) -> Principal {
    Principal::new(PrincipalParts {
        subject: subject.into(),
        issuer: issuer.into(),
        realms: realms.iter().copied().collect(),
        roles: roles.iter().map(|r| r.to_string()).collect(),
        method: Some(AuthMethod::Oidc),
        ..PrincipalParts::default()
    })
}

fn every_row() -> Vec<CatalogueRow> {
    let conditional = Grant::new(
        "payroll",
        Effect::Allow,
        Action::Read,
        Resource::Property {
            realm: R,
            ns: NS,
            property: "salary".into(),
        },
    )
    .expect("grant")
    .when(vec![
        AttrPredicate::Eq("dept".into(), "finance".into()),
        AttrPredicate::In("site".into(), ["lon".to_string(), "nyc".to_string()].into_iter().collect()),
        AttrPredicate::HasAll("groups".into(), BTreeSet::new()),
        AttrPredicate::NotEq("contractor".into(), "yes".into()),
    ])
    .expect("condition")
    .valid_until(1_900_000_000_000)
    .granted_by("local/sec");
    vec![
        CatalogueRow::Role {
            name: "payroll".into(),
            realm: Some(R),
        },
        CatalogueRow::Role {
            name: "operators".into(),
            realm: None,
        },
        CatalogueRow::Role {
            name: "interns".into(),
            realm: Some(R),
        },
        CatalogueRow::Grant(conditional),
        CatalogueRow::Grant(
            Grant::new(
                "interns",
                Effect::Deny,
                Action::Read,
                Resource::Label {
                    realm: R,
                    ns: NS,
                    label: "Salary".into(),
                },
            )
            .expect("deny"),
        ),
        CatalogueRow::Grant(
            Grant::new(
                "operators",
                Effect::Allow,
                Action::Execute,
                Resource::Procedure("engram.algo.pagerank".into()),
            )
            .expect("execute"),
        ),
        CatalogueRow::Grant(
            Grant::new("operators", Effect::Allow, Action::Trace, Resource::Server).expect("trace"),
        ),
        CatalogueRow::Binding {
            issuer: "https://idp.example".into(),
            subject: "alice".into(),
            role: "payroll".into(),
            realm: Some(R),
        },
        CatalogueRow::Binding {
            issuer: "cert".into(),
            subject: "ops".into(),
            role: "operators".into(),
            realm: None,
        },
        CatalogueRow::Org {
            issuer: "https://zitadel.example".into(),
            org: "31337".into(),
            realm: R,
        },
        CatalogueRow::Revocation {
            issuer: "cert".into(),
            subject: "mallory".into(),
            at_ms: 42,
        },
        CatalogueRow::Request(PendingRequest {
            id: "r-1".into(),
            op: RequestOp::DestroyKeys(R),
            requester: ("local".into(), "kate".into()),
            created_ms: 5,
            expires_ms: 86_400_005,
        }),
        CatalogueRow::Request(PendingRequest {
            id: "r-8".into(),
            op: RequestOp::DropNamespace { realm: R, ns: Namespace(2) },
            requester: ("local".into(), "kate".into()),
            created_ms: 12,
            expires_ms: 86_400_012,
        }),
        CatalogueRow::Request(PendingRequest {
            id: "r-10".into(),
            op: RequestOp::DropRealm(R),
            requester: ("local".into(), "kate".into()),
            created_ms: 13,
            expires_ms: 86_400_013,
        }),
        CatalogueRow::Namespace {
            ns: Namespace(5),
            owner: None,
        },
        CatalogueRow::Namespace {
            ns: Namespace(3),
            owner: Some(Realm(8)),
        },
        CatalogueRow::Request(PendingRequest {
            id: "r-2".into(),
            op: RequestOp::UnbindKeys(R),
            requester: ("cert".into(), "omar".into()),
            created_ms: 6,
            expires_ms: 86_400_006,
        }),
        CatalogueRow::Request(PendingRequest {
            id: "r-3".into(),
            op: RequestOp::RebindKeys {
                realm: R,
                custodian: "acme-next".into(),
            },
            requester: ("local".into(), "kate".into()),
            created_ms: 7,
            expires_ms: 86_400_007,
        }),
        CatalogueRow::Request(PendingRequest {
            id: "r-4".into(),
            op: RequestOp::BindOrg {
                issuer: "https://zitadel.example".into(),
                org: "31338".into(),
                realm: R,
            },
            requester: ("local".into(), "sec".into()),
            created_ms: 8,
            expires_ms: 86_400_008,
        }),
        CatalogueRow::Request(PendingRequest {
            id: "r-5".into(),
            op: RequestOp::NoAuditReads {
                realm: R,
                ns: NS,
                property: "salary".into(),
            },
            requester: ("local".into(), "sec".into()),
            created_ms: 9,
            expires_ms: 86_400_009,
        }),
        CatalogueRow::Request(PendingRequest {
            id: "r-6".into(),
            op: RequestOp::UnbindOrg {
                issuer: "https://zitadel.example".into(),
                org: "31338".into(),
                realm: R,
            },
            requester: ("local".into(), "sec".into()),
            created_ms: 10,
            expires_ms: 86_400_010,
        }),
        CatalogueRow::ColumnKey {
            realm: R,
            ns: NS,
            name: "hr".into(),
            generations: vec![3, 4],
        },
        CatalogueRow::EncryptedProperty {
            realm: R,
            ns: NS,
            property: "salary".into(),
            searchable: false,
            key: "hr".into(),
            audit_reads: true,
            state: ColumnPhase::Pending,
        },
        CatalogueRow::EncryptedProperty {
            realm: R,
            ns: NS,
            property: "email".into(),
            searchable: true,
            key: "hr".into(),
            audit_reads: false,
            state: ColumnPhase::Active,
        },
        CatalogueRow::EncryptedProperty {
            realm: R,
            ns: NS,
            property: "badge".into(),
            searchable: true,
            key: "gone".into(),
            audit_reads: false,
            state: ColumnPhase::Shredded,
        },
        CatalogueRow::EncryptedProperty {
            realm: R,
            ns: NS,
            property: "plan".into(),
            searchable: false,
            key: "hr".into(),
            audit_reads: false,
            state: ColumnPhase::Decrypting,
        },
        CatalogueRow::ColumnReseal {
            realm: R,
            ns: NS,
            name: "hr".into(),
            from: vec![3],
            to: 4,
            cursor: 256,
            state: ResealPhase::Resealing,
        },
        CatalogueRow::ColumnReseal {
            realm: R,
            ns: NS,
            name: "old".into(),
            from: vec![5, 6],
            to: 7,
            cursor: 9_000,
            state: ResealPhase::Retired,
        },
        CatalogueRow::Request(PendingRequest {
            id: "r-7".into(),
            op: RequestOp::ResealColumnKey {
                realm: R,
                ns: NS,
                name: "hr".into(),
            },
            requester: ("local".into(), "tad".into()),
            created_ms: 11,
            expires_ms: 86_400_011,
        }),
        CatalogueRow::LegalHold { realm: R, since_ms: 13 },
        CatalogueRow::Request(PendingRequest {
            id: "r-9".into(),
            op: RequestOp::ReleaseLegalHold(R),
            requester: ("local".into(), "sec".into()),
            created_ms: 14,
            expires_ms: 86_400_014,
        }),
        CatalogueRow::Request(PendingRequest {
            id: "r-10".into(),
            op: RequestOp::EraseSubject {
                issuer: "https://idp.example".into(),
                subject: "alice@corp.example".into(),
            },
            requester: ("local".into(), "sec".into()),
            created_ms: 15,
            expires_ms: 86_400_015,
        }),
    ]
}

/// A legal hold is one fact per realm (remediation plan M35): placed again
/// at another moment, it is the same row, and a release's delete reaches it
/// whenever it was placed. Its release is a request a security
/// administrator approves.
#[test]
fn a_legal_hold_is_one_row_per_realm_and_its_release_is_a_security_administrators_request() {
    let first = CatalogueRow::LegalHold { realm: R, since_ms: 1 };
    let later = CatalogueRow::LegalHold { realm: R, since_ms: 99 };
    assert_eq!(first.identity(), later.identity(), "the moment is not the fact");
    assert_ne!(first.identity(), CatalogueRow::LegalHold { realm: Realm(8), since_ms: 1 }.identity());
    assert_eq!(first.kind(), Kind::LEGAL_HOLD);
    let mut policy = PolicySnapshot::new();
    let before = format!("{policy:?}");
    policy.apply(&first).expect("a hold applies as nothing");
    assert_eq!(format!("{policy:?}"), before, "a legal hold is not policy");
    let release = RequestOp::ReleaseLegalHold(R);
    assert_eq!(release.describe(), "RELEASE LEGAL HOLD ON REALM 7");
    assert_eq!(release.realm(), R);
    assert_eq!(release.rights(), vec![engram_authz::AdminRight::ManageLegalHolds]);
    assert!(engram_authz::BuiltinRole::SecurityAdmin.rights().contains(&engram_authz::AdminRight::ManageLegalHolds));
    for other in [engram_authz::BuiltinRole::KeyAdmin, engram_authz::BuiltinRole::TenantAdmin(R), engram_authz::BuiltinRole::Auditor] {
        assert!(!other.rights().contains(&engram_authz::AdminRight::ManageLegalHolds), "{other:?}");
    }
}

/// An erasure (remediation plan M35) is a security administrator's request,
/// filed under the system realm: it names no realm, since a subject is
/// erased from every one. Listed, it names whom it erases, for the approver;
/// on the record it does not, since a record keeps what it names for good.
#[test]
fn an_erasure_is_a_security_administrators_request_and_its_record_names_no_subject() {
    let erase = RequestOp::EraseSubject {
        issuer: "https://idp.example".into(),
        subject: "alice@corp.example".into(),
    };
    assert_eq!(erase.describe(), "ERASE SUBJECT 'alice@corp.example' ISSUER 'https://idp.example'");
    assert_eq!(erase.recorded(), "ERASE SUBJECT", "the record names the subject");
    assert_eq!(erase.realm(), engram_authz::SYSTEM_REALM);
    assert_eq!(erase.rights(), vec![engram_authz::AdminRight::EraseSubjects]);
    assert_eq!(RequestOp::ReleaseLegalHold(R).recorded(), RequestOp::ReleaseLegalHold(R).describe());
    assert!(engram_authz::BuiltinRole::SecurityAdmin.rights().contains(&engram_authz::AdminRight::EraseSubjects));
    for other in [
        engram_authz::BuiltinRole::ServerAdmin,
        engram_authz::BuiltinRole::KeyAdmin,
        engram_authz::BuiltinRole::TenantAdmin(R),
        engram_authz::BuiltinRole::Auditor,
    ] {
        assert!(!other.rights().contains(&engram_authz::AdminRight::EraseSubjects), "{other:?}");
    }
}

/// A backup of the store holds every tenant's data (ledger L-2180): the
/// server administrator backs it up, and no other built-in role, a tenant's
/// least of all.
#[test]
fn only_the_server_administrator_backs_up_the_store() {
    assert!(engram_authz::BuiltinRole::ServerAdmin.rights().contains(&engram_authz::AdminRight::BackupStore));
    for other in [
        engram_authz::BuiltinRole::SecurityAdmin,
        engram_authz::BuiltinRole::KeyAdmin,
        engram_authz::BuiltinRole::TenantAdmin(R),
        engram_authz::BuiltinRole::Auditor,
    ] {
        assert!(!other.rights().contains(&engram_authz::AdminRight::BackupStore), "{other:?}");
    }
}

/// A row written before encrypted properties carried a state was written
/// only once its backfill had run: it reads as `Active`, and its identity is
/// the one a state change replaces.
#[test]
fn an_encrypted_property_row_of_the_older_form_reads_as_active() {
    let row = CatalogueRow::EncryptedProperty {
        realm: R,
        ns: NS,
        property: "salary".into(),
        searchable: false,
        key: "hr".into(),
        audit_reads: false,
        state: ColumnPhase::Active,
    };
    let mut older = row.encode();
    older.pop();
    older[1] = 2;
    assert_eq!(CatalogueRow::decode(row.kind(), &older), Ok(row.clone()));
    let pending = CatalogueRow::EncryptedProperty {
        realm: R,
        ns: NS,
        property: "salary".into(),
        searchable: false,
        key: "hr".into(),
        audit_reads: false,
        state: ColumnPhase::Pending,
    };
    assert_eq!(row.identity(), pending.identity(), "a change of state replaces the row");
    let mut unknown = pending.encode();
    *unknown.last_mut().expect("a state byte") = 9;
    assert!(CatalogueRow::decode(row.kind(), &unknown).is_err(), "an unknown state is refused");
}

#[test]
fn every_catalogue_row_survives_its_codec_and_its_identity_ignores_provenance() {
    for row in every_row() {
        let bytes = row.encode();
        assert_eq!(CatalogueRow::decode(row.kind(), &bytes), Ok(row.clone()), "{row:?}");
        assert!(CATALOGUE_KINDS.contains(&row.kind()));
    }
    let g = Grant::new("payroll", Effect::Allow, Action::Read, Resource::Realm(R)).expect("g");
    let a = CatalogueRow::Grant(g.clone().granted_by("one"));
    let b = CatalogueRow::Grant(g.clone().granted_by("another"));
    assert_eq!(a.identity(), b.identity(), "granting one thing twice is one grant");
    assert_ne!(a.encode(), b.encode(), "but the value records who granted it");
    let later = CatalogueRow::Grant(g.valid_until(10));
    assert_ne!(a.identity(), later.identity(), "a time-boxed grant is a different grant");
    let r1 = CatalogueRow::Revocation {
        issuer: "i".into(),
        subject: "s".into(),
        at_ms: 1,
    };
    let r2 = CatalogueRow::Revocation {
        issuer: "i".into(),
        subject: "s".into(),
        at_ms: 2,
    };
    assert_eq!(r1.identity(), r2.identity(), "a later revocation replaces an earlier");
}

#[test]
fn a_corrupt_catalogue_row_is_refused_and_never_panics() {
    for row in every_row() {
        let bytes = row.encode();
        // Every truncation.
        for n in 0..bytes.len() {
            assert!(CatalogueRow::decode(row.kind(), &bytes[..n]).is_err(), "{row:?} cut at {n}");
        }
        // A trailing byte.
        let mut long = bytes.clone();
        long.push(0);
        assert_eq!(
            CatalogueRow::decode(row.kind(), &long),
            Err(CatalogueError::Malformed("trailing bytes"))
        );
        // Every single-byte change decodes to something or is refused, and
        // never panics.
        for i in 0..bytes.len() {
            for flip in [0x01u8, 0x80, 0xFF] {
                let mut b = bytes.clone();
                b[i] ^= flip;
                let _ = CatalogueRow::decode(row.kind(), &b);
            }
        }
    }
    assert_eq!(
        CatalogueRow::decode(Kind::GRANT, &[9]),
        Err(CatalogueError::UnknownVersion(9))
    );
    assert!(matches!(
        CatalogueRow::decode(Kind::NODE, &[1]),
        Err(CatalogueError::UnknownKind(_))
    ));
    // A length that claims more than a row may hold is refused before it is
    // allocated.
    let mut huge = vec![1u8];
    huge.extend_from_slice(&u32::MAX.to_be_bytes());
    assert!(CatalogueRow::decode(Kind::ROLE_DEF, &huge).is_err());
    // A grant the model refuses — READ on the server — does not come back
    // from disk either.
    let mut bad = vec![1u8];
    let role = b"x";
    bad.extend_from_slice(&(role.len() as u32).to_be_bytes());
    bad.extend_from_slice(role);
    bad.extend_from_slice(&[1, 1, 1, 0, 0, 0, 0, 0, 0]);
    assert!(CatalogueRow::decode(Kind::GRANT, &bad).is_err());
}

/// A column key's row, and a reseal's, hold up to the most generations a
/// reseal holds (L-1532): the one a key keeps, the reseal's new one, and one
/// more for each time a reseal begins again after a restore closed the
/// generation it moved values to. The decoder's bound was raised to that,
/// from the most a key keeps and one or two more, so a row a reseal begun
/// again writes is read back at the next boot; a row of that many decodes,
/// and one past it is refused, by name, before its generations are read.
#[test]
fn a_column_key_or_reseal_row_holds_up_to_the_most_a_reseal_holds_and_no_more() {
    use engram_authz::{MAX_COLUMN_GENERATIONS, MAX_RESEAL_GENERATIONS};
    const { assert!(MAX_RESEAL_GENERATIONS > MAX_COLUMN_GENERATIONS + 2, "the control: the bound is the reseal's") };
    for n in [MAX_RESEAL_GENERATIONS, MAX_RESEAL_GENERATIONS + 1] {
        let generations: Vec<u32> = (1..=n as u32).collect();
        let rows = [
            (
                CatalogueRow::ColumnKey {
                    realm: R,
                    ns: NS,
                    name: "hr".into(),
                    generations: generations.clone(),
                },
                "a column key's generations",
            ),
            (
                CatalogueRow::ColumnReseal {
                    realm: R,
                    ns: NS,
                    name: "hr".into(),
                    from: generations,
                    to: n as u32 + 1,
                    cursor: 0,
                    state: ResealPhase::Resealing,
                },
                "a reseal's generations",
            ),
        ];
        for (row, what) in rows {
            let decoded = CatalogueRow::decode(row.kind(), &row.encode());
            if n <= MAX_RESEAL_GENERATIONS {
                assert_eq!(decoded, Ok(row), "{what}: a row of {n}, the most a reseal holds, was not read back");
            } else {
                assert_eq!(decoded, Err(CatalogueError::Malformed(what)), "{what}: a row of {n} was not refused by name");
            }
        }
    }
}

#[test]
fn a_policy_rebuilt_from_its_rows_answers_as_the_original() {
    let mut s = PolicySnapshot::new();
    for row in every_row() {
        s.apply(&row).expect("applies");
    }
    let alice = person("alice", "https://idp.example", &[R], &[]);
    let p = SessionPolicy::compile(&alice, &s, 1_000).expect("compiles");
    assert!(p.roles().contains("payroll"), "the binding is honoured");
    assert_eq!(s.org_realm("https://zitadel.example", "31337"), Some(R));
    let mallory = Principal::new(PrincipalParts {
        subject: "mallory".into(),
        issuer: "cert".into(),
        authenticated_at_ms: 40,
        ..PrincipalParts::default()
    });
    assert!(SessionPolicy::compile(&mallory, &s, 1_000).is_err(), "the revocation holds");
}

#[test]
fn dropping_a_role_drops_its_grants_and_bindings_and_a_builtin_cannot_be_dropped() {
    let mut s = PolicySnapshot::new();
    for row in every_row() {
        s.apply(&row).expect("applies");
    }
    let before = s.epoch();
    s.drop_role("payroll").expect("drops");
    assert!(s.epoch() > before, "the change reaches every session");
    assert!(s.role("payroll").is_none());
    assert!(s.grants().iter().all(|g| g.role() != "payroll"));
    assert!(!s.is_bound("https://idp.example", "alice", "payroll"));
    assert_eq!(s.drop_role("payroll"), Err(PolicyError::UnknownRole("payroll".into())));
    assert_eq!(
        s.drop_role("security_admin"),
        Err(PolicyError::ReservedName("security_admin".into()))
    );
    assert_eq!(
        s.drop_role("tenant_admin:7"),
        Err(PolicyError::ReservedName("tenant_admin:7".into()))
    );
}

#[test]
fn revoking_by_match_removes_allows_denies_or_both() {
    let mut s = PolicySnapshot::new();
    s.declare_role("r", Some(R)).expect("role");
    let res = Resource::Namespace(R, NS);
    for e in [Effect::Allow, Effect::Deny] {
        s.grant(Grant::new("r", e, Action::Write, res.clone()).expect("g")).expect("grant");
    }
    s.grant(
        Grant::new("r", Effect::Allow, Action::Write, res.clone())
            .expect("g")
            .valid_until(99),
    )
    .expect("a time-boxed twin");
    let denies = s.revoke_matching("r", Some(Effect::Deny), Action::Write, &res);
    assert_eq!(denies.len(), 1);
    let allows = s.revoke_matching("r", None, Action::Write, &res);
    assert_eq!(allows.len(), 2, "both allows, whatever their expiry");
    assert!(s.grants().is_empty());
    assert!(s.revoke_matching("r", None, Action::Write, &res).is_empty());
}

#[test]
fn an_organisation_bound_for_one_issuer_does_not_bind_it_for_another() {
    let mut s = PolicySnapshot::new();
    s.bind_org("https://a.example", "42", Realm(1)).expect("bind");
    s.bind_org("", "43", Realm(2)).expect("every issuer");
    assert_eq!(s.org_realm("https://a.example", "42"), Some(Realm(1)));
    assert_eq!(s.org_realm("https://b.example", "42"), None);
    assert_eq!(s.org_realm("https://b.example", "43"), Some(Realm(2)));
    s.bind_org("https://b.example", "43", Realm(3)).expect("an issuer's own");
    assert_eq!(s.org_realm("https://b.example", "43"), Some(Realm(3)), "the specific binding wins");
    assert!(s.unbind_org("https://a.example", "42"));
    assert!(!s.unbind_org("https://a.example", "42"));
    assert_eq!(s.org_realm("https://a.example", "42"), None);
}

#[test]
fn a_shredded_realm_is_refused_to_every_session_and_can_be_granted_nothing() {
    let mut s = PolicySnapshot::new();
    s.declare_role("readers", Some(R)).expect("role");
    s.grant(Grant::new("readers", Effect::Allow, Action::Read, Resource::Realm(R)).expect("g"))
        .expect("grant");
    s.grant(
        Grant::new("readers", Effect::Allow, Action::Read, Resource::Realm(R))
            .expect("g"),
    )
    .expect("the same grant twice is one grant");
    assert_eq!(s.grants().len(), 1);
    let reader = person("r", "i", &[R, Realm(8)], &["readers"]);
    let p = SessionPolicy::compile(&reader, &s, 0).expect("compiles");
    assert!(p.may(Action::Read, &Resource::Namespace(R, NS)));

    s.shred(R);
    assert!(s.is_shredded(R));
    assert_eq!(p.revalidate(&s, 0), Validity::Recompile, "the next statement recompiles");
    let after = SessionPolicy::compile(&reader, &s, 0).expect("compiles");
    assert_eq!(
        after.decide(Action::Read, &Resource::Namespace(R, NS)),
        engram_authz::Decision::Deny(Denial::Shredded)
    );
    assert!(!after.may_read_ns(R, NS), "nothing binds to it at LOGON either");
    assert_eq!(
        s.grant(Grant::new("readers", Effect::Allow, Action::Write, Resource::Realm(R)).expect("g")),
        Err(PolicyError::Shredded(R))
    );
    assert_eq!(s.bind("i", "someone", "readers"), Err(PolicyError::Shredded(R)));
    assert_eq!(s.bind_org("", "org", R), Err(PolicyError::Shredded(R)));
    // The grant stays in the catalogue — the record of who could reach it.
    assert_eq!(s.grants().len(), 1);
}

#[test]
fn a_request_is_approved_by_a_second_principal_never_by_its_requester_under_any_issuer() {
    let req = PendingRequest {
        id: "r-9".into(),
        op: RequestOp::DestroyKeys(R),
        requester: ("https://idp.example".into(), "kate".into()),
        created_ms: 0,
        expires_ms: 100,
    };
    assert_eq!(req.op.rights(), vec![engram_authz::AdminRight::ManageKeys]);
    let kate_again = person("kate", "https://idp.example", &[], &["key_admin"]);
    let kate_elsewhere = person("KATE", "cert", &[], &["key_admin"]);
    let omar = person("omar", "cert", &[], &["key_admin"]);
    assert_eq!(req.check_approver(&kate_again, 10), Err(ApprovalError::SamePrincipal));
    assert_eq!(
        req.check_approver(&kate_elsewhere, 10),
        Err(ApprovalError::SamePrincipal),
        "the same subject from a second issuer is the same person"
    );
    assert_eq!(req.check_approver(&omar, 10), Ok(()));
    assert_eq!(req.check_approver(&omar, 100), Err(ApprovalError::Expired));
}

#[test]
fn a_bootstrap_token_opens_one_session_holding_security_admin_and_nothing_else() {
    let rng = SystemKeyRng::new();
    let (auth, token) = BootstrapAuthenticator::arm(&rng, 1_000, 60_000).expect("arm");
    assert!(token.expose_token().starts_with(engram_authz::BOOTSTRAP_TOKEN_PREFIX));
    assert_eq!(token.expose_token().len(), engram_authz::BOOTSTRAP_TOKEN_PREFIX.len() + 64);
    let wrong = Credentials::Basic {
        principal: BOOTSTRAP_PRINCIPAL,
        password: "egb1_0000",
    };
    assert!(auth.accepts(&wrong));
    assert!(auth.authenticate(&wrong, 2_000).is_err());
    assert!(auth.is_armed(2_000), "a wrong guess does not burn the token");
    let right = Credentials::Basic {
        principal: BOOTSTRAP_PRINCIPAL,
        password: token.expose_token(),
    };
    let p = auth.authenticate(&right, 2_000).expect("the token opens a session");
    assert_eq!(p.method(), AuthMethod::Bootstrap);
    assert_eq!(p.roles().iter().collect::<Vec<_>>(), vec!["security_admin"]);
    assert!(p.realms().is_empty(), "it belongs to no realm, so it reads nothing");
    assert!(!p.is_strong());
    assert_eq!(p.expires_at_ms(), Some(61_000), "the session dies with the token's window");
    assert!(!auth.is_armed(2_000));
    assert!(auth.authenticate(&right, 2_001).is_err(), "single use");

    let (late, token) = BootstrapAuthenticator::arm(&rng, 0, 10).expect("arm");
    let creds = Credentials::Basic {
        principal: BOOTSTRAP_PRINCIPAL,
        password: token.expose_token(),
    };
    assert!(late.authenticate(&creds, 10).is_err(), "expired at its window");
    assert!(!auth.accepts(&Credentials::Basic {
        principal: "alice",
        password: "x"
    }));
    let never = BootstrapAuthenticator::disarmed();
    assert!(never.authenticate(&creds, 0).is_err());
}

/// A system corpus is shared: a tenant is granted a READ of it like any
/// other resource, and never anything more — a write there, or a read of any
/// other realm, still needs the realm (security milestone §7).
#[test]
fn a_shared_corpus_is_read_on_a_grant_and_written_only_from_its_realm() {
    let corpus = Resource::Namespace(engram_authz::SYSTEM_REALM, Namespace(5));
    let mut s = PolicySnapshot::new();
    s.declare_role("drugs", None).expect("role");
    for action in [Action::Read, Action::Write] {
        s.grant(Grant::new("drugs", Effect::Allow, action, corpus.clone()).expect("grant")).expect("grant");
    }
    s.grant(Grant::new("drugs", Effect::Allow, Action::Read, Resource::Realm(Realm(8))).expect("grant"))
        .expect("grant");
    let alice = person("alice", "local", &[R], &["drugs"]);
    let p = SessionPolicy::compile(&alice, &s, 0).expect("compiles");
    assert!(p.may(Action::Read, &corpus), "granted, and shared");
    assert!(p.may_read_ns(engram_authz::SYSTEM_REALM, Namespace(5)));
    assert!(!p.may(Action::Write, &corpus), "a write needs the realm, whatever is granted");
    assert!(!p.may_read_ns(engram_authz::SYSTEM_REALM, Namespace(6)), "a grant on one corpus reads no other");
    assert_eq!(
        p.decide(Action::Read, &Resource::Realm(Realm(8))),
        engram_authz::Decision::Deny(Denial::OutsideRealms),
        "another TENANT's realm is still refused before its grants"
    );
}

/// A role name is 1 to `MAX_ROLE_NAME` bytes: every session's policy carries
/// the names it holds, so the catalogue takes none of unbounded size.
#[test]
fn a_role_name_is_bounded() {
    let mut s = PolicySnapshot::new();
    let at = "r".repeat(engram_authz::MAX_ROLE_NAME);
    assert!(s.declare_role(&at, None).is_ok());
    let past = "r".repeat(engram_authz::MAX_ROLE_NAME + 1);
    assert_eq!(s.declare_role(&past, None), Err(PolicyError::BadRoleName(past.len())));
    assert_eq!(s.declare_role("", None), Err(PolicyError::BadRoleName(0)));
}

/// Role names are scoped to their realm (remediation plan M15): two realms'
/// roles of one name are two facts, each bound and dropped on its own, and a
/// role of the whole server keeps the row key it had before — as does a
/// binding of one. A binding written before, which names its role alone,
/// still reads, as a legacy row the name resolves.
#[test]
fn two_realms_roles_of_one_name_are_two_facts_and_an_older_binding_still_reads() {
    let seven = CatalogueRow::Role {
        name: "reader".into(),
        realm: Some(R),
    };
    let eight = CatalogueRow::Role {
        name: "reader".into(),
        realm: Some(Realm(8)),
    };
    assert_ne!(seven.identity(), eight.identity());
    let mut older = Vec::new();
    older.extend_from_slice(&(6u32).to_be_bytes());
    older.extend_from_slice(b"reader");
    let server = CatalogueRow::Role {
        name: "reader".into(),
        realm: None,
    };
    assert_eq!(server.identity(), older, "a server role's row is where it was");
    // And a realm's role was filed there too, under its name alone, which a
    // boot must know it by to settle it under the key it has now.
    assert_eq!(seven.legacy_identity(), Some(older.clone()), "a realm's role, as it was keyed then");
    assert_eq!(server.legacy_identity(), None, "a server role's identity has not changed");
    let bound = |realm: Option<Realm>| CatalogueRow::Binding {
        issuer: "local".into(),
        subject: "alice".into(),
        role: "reader".into(),
        realm,
    };
    assert_ne!(bound(Some(R)).identity(), bound(Some(Realm(8))).identity());

    // A binding as the release before wrote it.
    let legacy = CatalogueRow::LegacyBinding {
        issuer: "local".into(),
        subject: "alice".into(),
        role: "reader".into(),
    };
    let bytes = legacy.encode();
    assert_eq!(bytes[0], 1, "the older format");
    assert_eq!(CatalogueRow::decode(Kind::SUBJECT_ROLE, &bytes), Ok(legacy.clone()));
    assert_eq!(legacy.identity(), bound(None).identity(), "the same fact, for a role of the whole server");
    let mut s = PolicySnapshot::new();
    s.apply(&seven).expect("a role");
    s.apply(&legacy).expect("its name resolves to the one role of it");
    assert!(s.is_bound_in("local", "alice", &(Some(R), "reader".to_string())));
    // Once two realms hold the name, a name alone does not say which.
    s.apply(&eight).expect("another realm's role of the name");
    assert_eq!(s.apply(&legacy), Err(PolicyError::AmbiguousRole("reader".into())));
    assert!(s.apply(&bound(Some(Realm(8)))).is_ok());
    s.drop_role_in(Some(Realm(8)), "reader").expect("drops realm 8's");
    assert!(s.is_bound_in("local", "alice", &(Some(R), "reader".to_string())), "realm 7's binding stays");
    assert!(!s.is_bound_in("local", "alice", &(Some(Realm(8)), "reader".to_string())));
    assert!(s.role_in(Some(R), "reader").is_some());
    // And a name the server's role holds is no realm's, nor the reverse.
    assert_eq!(s.declare_role("reader", None), Err(PolicyError::RoleExists("reader".into())));
    s.declare_role("ops", None).expect("the server's");
    assert_eq!(s.declare_role("ops", Some(R)), Err(PolicyError::RoleExists("ops".into())));
}
