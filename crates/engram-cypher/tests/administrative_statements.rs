//! The administrative statements (security milestone §4.6): their grammar,
//! and the two properties that make them safe to add to a query language —
//! they are recognised at the top of a statement only, so none rides inside
//! a subquery or a union, and their words are not reserved, so a property
//! called `role` means what it always meant.

use engram_cypher::{AdminCmd, AdminCondition, AdminResource, AdminUser, Stmt, parse_any, parse_statement};

fn admin(src: &str) -> AdminCmd {
    match parse_any(src).unwrap_or_else(|e| panic!("{src}: {e}")) {
        Stmt::Admin(cmd) => cmd,
        other => panic!("{src} parsed as {other:?}"),
    }
}

fn user(s: &str, i: Option<&str>) -> AdminUser {
    AdminUser {
        subject: s.into(),
        issuer: i.map(str::to_string),
    }
}

#[test]
fn every_administrative_statement_parses_to_what_it_says() {
    assert_eq!(
        admin("CREATE ROLE payroll IF NOT EXISTS FOR REALM 7"),
        AdminCmd::CreateRole { name: "payroll".into(), realm: Some(7), if_not_exists: true }
    );
    assert_eq!(
        admin("drop role payroll if exists"),
        AdminCmd::DropRole { name: "payroll".into(), if_exists: true, realm: None }
    );
    assert_eq!(
        admin("GRANT ROLE payroll TO USER 'alice@corp.example' ISSUER 'https://idp.example'"),
        AdminCmd::GrantRole {
            role: "payroll".into(),
            realm: None,
            user: user("alice@corp.example", Some("https://idp.example"))
        }
    );
    assert_eq!(
        admin("REVOKE ROLE payroll FROM USER 'alice'"),
        AdminCmd::RevokeRole { role: "payroll".into(), realm: None, user: user("alice", None) }
    );
    // A role's name is its realm's (remediation plan M15): where roles of
    // two realms share one, the statement names which.
    assert_eq!(
        admin("DROP ROLE `reader:7` IF EXISTS FOR REALM 8"),
        AdminCmd::DropRole { name: "reader:7".into(), if_exists: true, realm: Some(8) }
    );
    assert_eq!(
        admin("DROP ROLE payroll FOR REALM 7"),
        AdminCmd::DropRole { name: "payroll".into(), if_exists: false, realm: Some(7) }
    );
    assert_eq!(
        admin("GRANT ROLE payroll FOR REALM 7 TO USER 'alice'"),
        AdminCmd::GrantRole { role: "payroll".into(), realm: Some(7), user: user("alice", None) }
    );
    assert_eq!(
        admin("REVOKE ROLE payroll FOR REALM 7 FROM USER 'alice'"),
        AdminCmd::RevokeRole { role: "payroll".into(), realm: Some(7), user: user("alice", None) }
    );
    assert_eq!(
        admin("GRANT READ ON GRAPH 7/1 TO payroll VALID UNTIL '2027-01-01T00:00:00Z'"),
        AdminCmd::Grant {
            deny: false,
            action: "READ".into(),
            resource: AdminResource::Graph { realm: 7, ns: 1 },
            role: "payroll".into(),
            condition: vec![],
            valid_until: Some("2027-01-01T00:00:00Z".into()),
        }
    );
    assert_eq!(
        admin("DENY READ ON GRAPH 7/1 PROPERTIES salary TO interns"),
        AdminCmd::Grant {
            deny: true,
            action: "READ".into(),
            resource: AdminResource::Property { realm: 7, ns: 1, property: "salary".into() },
            role: "interns".into(),
            condition: vec![],
            valid_until: None,
        }
    );
    assert_eq!(
        admin("REVOKE DENY READ ON GRAPH 7/1 NODES Person FROM interns"),
        AdminCmd::Revoke {
            deny: Some(true),
            action: "READ".into(),
            resource: AdminResource::Label { realm: 7, ns: 1, label: "Person".into() },
            role: "interns".into(),
        }
    );
    assert_eq!(
        admin("GRANT EXECUTE ON PROCEDURE engram.algo.pagerank TO analysts"),
        AdminCmd::Grant {
            deny: false,
            action: "EXECUTE".into(),
            resource: AdminResource::Procedure("engram.algo.pagerank".into()),
            role: "analysts".into(),
            condition: vec![],
            valid_until: None,
        }
    );
    assert_eq!(
        admin("GRANT TRACE ON SERVER TO operators"),
        AdminCmd::Grant {
            deny: false,
            action: "TRACE".into(),
            resource: AdminResource::Server,
            role: "operators".into(),
            condition: vec![],
            valid_until: None,
        }
    );
    assert_eq!(admin("SHOW ROLES"), AdminCmd::ShowRoles);
    assert_eq!(admin("SHOW REQUESTS"), AdminCmd::ShowRequests);
    assert_eq!(
        admin("SHOW PRIVILEGES ON GRAPH 7/1 PROPERTIES salary"),
        AdminCmd::ShowPrivileges {
            on: Some(AdminResource::Property { realm: 7, ns: 1, property: "salary".into() }),
            role: None,
            user: None,
        }
    );
    assert_eq!(
        admin("SHOW PRIVILEGES FOR USER 'alice'"),
        AdminCmd::ShowPrivileges { on: None, role: None, user: Some(user("alice", None)) }
    );
    assert_eq!(
        admin("REVOKE SESSIONS FOR USER 'mallory' ISSUER 'cert'"),
        AdminCmd::RevokeSessions { user: user("mallory", Some("cert")) }
    );
    assert_eq!(
        admin("BIND ORG '31337' ISSUER 'https://zitadel.example' TO REALM 7"),
        AdminCmd::BindOrg { org: "31337".into(), issuer: Some("https://zitadel.example".into()), realm: 7 }
    );
    assert_eq!(admin("UNBIND ORG '31337'"), AdminCmd::UnbindOrg { org: "31337".into(), issuer: None });
    assert_eq!(
        admin("BIND REALM 7 KEYS TO 'acme'"),
        AdminCmd::BindRealmKeys { realm: 7, custodian: "acme".into() }
    );
    assert_eq!(admin("UNBIND REALM 7 KEYS"), AdminCmd::UnbindRealmKeys { realm: 7 });
    assert_eq!(admin("ROTATE KEYS FOR REALM 7"), AdminCmd::RotateKeys { realm: 7 });
    assert_eq!(admin("DESTROY KEYS FOR REALM 7;"), AdminCmd::DestroyKeys { realm: 7 });
    assert_eq!(admin("APPROVE REQUEST 'r-1'"), AdminCmd::ApproveRequest { id: "r-1".into() });
    assert_eq!(admin("CREATE NAMESPACE 5 AS SYSTEM"), AdminCmd::CreateNamespace { ns: 5, owner: None });
    assert_eq!(
        admin("CREATE NAMESPACE 3 AS OVERLAY FOR REALM 8"),
        AdminCmd::CreateNamespace { ns: 3, owner: Some(8) }
    );
    assert_eq!(admin("SHOW NAMESPACES"), AdminCmd::ShowNamespaces);
    // An online backup of the paged store, and its report (ledger L-2180).
    assert_eq!(admin("BACKUP STORE TO '/backups/b1'"), AdminCmd::BackupStore { to: "/backups/b1".into() });
    assert_eq!(admin("backup store to '/b';"), AdminCmd::BackupStore { to: "/b".into() });
    assert_eq!(admin("SHOW BACKUP"), AdminCmd::ShowBackup);
    assert!(parse_any("BACKUP STORE TO ''").is_err(), "a backup names its directory");
    assert!(parse_any("BACKUP STORE '/b'").is_err(), "BACKUP STORE TO");
    assert!(parse_any("CREATE NAMESPACE 5 AS SHARED").is_err(), "SYSTEM or OVERLAY, nothing else");
    // A namespace's shred names its realm: there is no default to drop.
    assert_eq!(admin("DROP NAMESPACE 2 FOR REALM 7"), AdminCmd::DropNamespace { ns: 2, realm: 7 });
    assert_eq!(admin("drop namespace 2 for realm 7;"), AdminCmd::DropNamespace { ns: 2, realm: 7 });
    assert!(parse_any("DROP NAMESPACE 2").is_err(), "a drop names the realm");
    assert!(parse_any("DROP NAMESPACE 2 FOR REALM").is_err(), "and its number");
    // A tenant retired whole: the realm, by its number.
    assert_eq!(admin("DROP REALM 8"), AdminCmd::DropRealm { realm: 8 });
    assert_eq!(admin("drop realm 8;"), AdminCmd::DropRealm { realm: 8 });
    assert!(parse_any("DROP REALM").is_err(), "a drop names its realm");
    assert!(parse_any("DROP REALM acme").is_err(), "by its number");
}

/// A grant conditioned on the principal's attributes (decision D16): the
/// closed grammar — `attr.k = 'v'` and `attr.k IN [...]`, joined by `AND` —
/// after the role, on a GRANT or a DENY, and before a GRANT's expiry.
#[test]
fn a_grant_conditioned_on_the_principals_attributes_parses_to_its_terms() {
    assert_eq!(
        admin("GRANT READ ON GRAPH 7/1 TO staff WHERE attr.dept = 'hr' AND attr.region IN ['eu', 'uk'] VALID UNTIL '2027-01-01T00:00:00Z'"),
        AdminCmd::Grant {
            deny: false,
            action: "READ".into(),
            resource: AdminResource::Graph { realm: 7, ns: 1 },
            role: "staff".into(),
            condition: vec![
                AdminCondition::Eq { key: "dept".into(), value: "hr".into() },
                AdminCondition::In { key: "region".into(), values: vec!["eu".into(), "uk".into()] },
            ],
            valid_until: Some("2027-01-01T00:00:00Z".into()),
        }
    );
    assert_eq!(
        admin("deny write on graph 7/1 nodes Payroll to staff where attr.clearance = 'low'"),
        AdminCmd::Grant {
            deny: true,
            action: "WRITE".into(),
            resource: AdminResource::Label { realm: 7, ns: 1, label: "Payroll".into() },
            role: "staff".into(),
            condition: vec![AdminCondition::Eq { key: "clearance".into(), value: "low".into() }],
            valid_until: None,
        }
    );
    // Anything outside the closed grammar is refused, saying what it takes.
    for bad in [
        "GRANT READ ON GRAPH 7/1 TO staff WHERE dept = 'hr'",
        "GRANT READ ON GRAPH 7/1 TO staff WHERE attr.dept > 'hr'",
        "GRANT READ ON GRAPH 7/1 TO staff WHERE attr.dept = 7",
        "GRANT READ ON GRAPH 7/1 TO staff WHERE attr.dept IN []",
        "GRANT READ ON GRAPH 7/1 TO staff WHERE attr.dept = 'hr' OR attr.dept = 'ops'",
        "GRANT READ ON GRAPH 7/1 TO staff WHERE",
    ] {
        assert!(parse_any(bad).is_err(), "{bad} was taken");
    }
}

#[test]
fn use_namespace_begins_a_query_or_a_call_body_and_nothing_else() {
    use engram_cypher::stmt::{Clause, Query};
    let q = parse_statement("USE NAMESPACE 5 MATCH (d:Caraway) RETURN d").expect("parses");
    let Query::Single(s) = &q else { panic!("single") };
    assert_eq!(s.clauses[0], Clause::Use { namespace: 5 });
    assert!(!q.may_write(), "USE writes nothing");
    let q = parse_statement(
        "MATCH (p) CALL (p) { USE NAMESPACE 5 MATCH (d) RETURN d } \
         CALL { USE NAMESPACE 6 RETURN 1 AS x UNION USE NAMESPACE 7 RETURN 2 AS x } RETURN p, d, x",
    )
    .expect("parses");
    assert_eq!(q.namespaces_used().into_iter().collect::<Vec<_>>(), vec![5, 6, 7]);
    for bad in [
        "MATCH (n) USE NAMESPACE 5 RETURN n",
        "USE NAMESPACE MATCH (n) RETURN n",
        "USE NAMESPACE -1 MATCH (n) RETURN n",
        "USE NAMESPACE 5",
        "CALL { USE NAMESPACE 5 } RETURN 1",
        "MATCH (n) WHERE EXISTS { USE NAMESPACE 5 MATCH (d) RETURN d } RETURN n",
        "MATCH (n) RETURN COUNT { USE NAMESPACE 5 MATCH (d) RETURN d }",
    ] {
        assert!(parse_statement(bad).is_err(), "{bad} parsed");
    }
    // `use` stays an ordinary name.
    assert!(parse_statement("MATCH (use) RETURN use").is_ok());
}

#[test]
fn a_peer_equals_only_a_peer_of_the_same_source_and_id() {
    use engram_cypher::Value;
    use engram_cypher::value::Truth;
    let node = |id: u64| Value::Node { id, labels: vec!["Caraway".into()], props: Default::default() };
    let peer = |ns: u32, id: u64| Value::Peer { realm: 0, ns, value: Box::new(node(id)) };
    assert_eq!(peer(5, 1).eq3(&peer(5, 1)), Truth::True);
    assert_eq!(peer(5, 1).eq3(&peer(6, 1)), Truth::False, "another namespace's node 1");
    assert_eq!(peer(5, 1).eq3(&peer(5, 2)), Truth::False);
    assert_eq!(peer(5, 1).eq3(&node(1)), Truth::False, "never the local node of the same id");
    assert_eq!(node(1).eq3(&peer(5, 1)), Truth::False);
    assert_eq!(peer(5, 1).type_name(), "node");
}

#[test]
fn every_column_encryption_statement_parses_to_what_it_says() {
    assert_eq!(
        admin("CREATE COLUMN KEY hr_pii ON GRAPH 7/1"),
        AdminCmd::CreateColumnKey { name: "hr_pii".into(), realm: 7, ns: 1 }
    );
    assert_eq!(
        admin("rotate column key hr_pii on graph 7/1"),
        AdminCmd::RotateColumnKey { name: "hr_pii".into(), realm: 7, ns: 1, reseal: false }
    );
    assert_eq!(
        admin("ROTATE COLUMN KEY hr_pii ON GRAPH 7/1 RESEAL"),
        AdminCmd::RotateColumnKey { name: "hr_pii".into(), realm: 7, ns: 1, reseal: true }
    );
    assert_eq!(
        admin("DROP COLUMN KEY hr_pii ON GRAPH 7/1 CASCADE"),
        AdminCmd::DropColumnKey { name: "hr_pii".into(), realm: 7, ns: 1 }
    );
    assert_eq!(
        admin("ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr_pii"),
        AdminCmd::EncryptProperty { property: "salary".into(), realm: 7, ns: 1, key: "hr_pii".into(), searchable: false }
    );
    assert_eq!(
        admin("ALTER PROPERTY email ON GRAPH 7/1 ENCRYPT WITH KEY hr_pii MODE SEARCHABLE"),
        AdminCmd::EncryptProperty { property: "email".into(), realm: 7, ns: 1, key: "hr_pii".into(), searchable: true }
    );
    assert_eq!(
        admin("ALTER PROPERTY email ON GRAPH 7/1 ENCRYPT WITH KEY hr_pii MODE RANDOMIZED"),
        AdminCmd::EncryptProperty { property: "email".into(), realm: 7, ns: 1, key: "hr_pii".into(), searchable: false }
    );
    assert_eq!(
        admin("ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT"),
        AdminCmd::DecryptProperty { property: "salary".into(), realm: 7, ns: 1, force: false }
    );
    assert_eq!(
        admin("ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE"),
        AdminCmd::DecryptProperty { property: "salary".into(), realm: 7, ns: 1, force: true }
    );
    assert_eq!(
        admin("ALTER PROPERTY ssn ON GRAPH 7/1 AUDIT READS"),
        AdminCmd::AuditReads { property: "ssn".into(), realm: 7, ns: 1, on: true }
    );
    assert_eq!(
        admin("ALTER PROPERTY ssn ON GRAPH 7/1 NO AUDIT READS"),
        AdminCmd::AuditReads { property: "ssn".into(), realm: 7, ns: 1, on: false }
    );
    assert_eq!(
        admin("ALTER LABEL Person ON GRAPH 7/1 ENCRYPT phone WITH KEY hr_pii"),
        AdminCmd::EncryptLabelProperty { label: "Person".into(), property: "phone".into() }
    );
    assert_eq!(admin("SHOW ENCRYPTED PROPERTIES"), AdminCmd::ShowEncrypted { graph: None });
    assert_eq!(admin("SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1"), AdminCmd::ShowEncrypted { graph: Some((7, 1)) });
}

/// The legal hold's statements (remediation plan M35) parse to what they
/// say, are refused when they name no realm, ride inside no query, and take
/// no word from a query: a query never begins with `SET`, and `legal`,
/// `hold` and `release` stay names.
#[test]
fn the_legal_hold_statements_parse_to_what_they_say_and_take_nothing_from_a_query() {
    assert_eq!(admin("SET LEGAL HOLD ON REALM 9"), AdminCmd::SetLegalHold { realm: 9 });
    assert_eq!(admin("set legal hold on realm 0"), AdminCmd::SetLegalHold { realm: 0 });
    assert_eq!(admin("RELEASE LEGAL HOLD ON REALM 9"), AdminCmd::ReleaseLegalHold { realm: 9 });
    assert_eq!(admin("SHOW LEGAL HOLDS"), AdminCmd::ShowLegalHolds);
    assert_eq!(admin("show legal holds;"), AdminCmd::ShowLegalHolds);
    assert!(parse_any("SHOW LEGAL").is_err(), "the listing names what it lists");
    for bad in [
        "SET LEGAL HOLD",
        "SET LEGAL HOLD ON 9",
        "SET LEGAL HOLD REALM 9",
        "SET LEGAL HOLD ON REALM -1",
        "SET LEGAL HOLD ON GRAPH 9/1",
        "RELEASE LEGAL HOLD ON REALM",
        "RELEASE LEGAL ON REALM 9",
        "SET LEGAL HOLD ON REALM 9 EXTRA",
    ] {
        assert!(parse_any(bad).is_err(), "{bad} parsed");
    }
    for smuggled in [
        "CALL { SET LEGAL HOLD ON REALM 9 } RETURN 1",
        "MATCH (n) RETURN n UNION RELEASE LEGAL HOLD ON REALM 9",
        "RETURN 1; RELEASE LEGAL HOLD ON REALM 9",
    ] {
        assert!(!matches!(parse_any(smuggled), Ok(Stmt::Admin(_))), "{smuggled} parsed as administration");
    }
    for q in [
        "MATCH (legal:Hold) SET legal.release = true RETURN legal",
        "MATCH (n) SET n.legal = 1, n.hold = 2",
        "WITH 1 AS release RETURN release",
    ] {
        parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        assert!(matches!(parse_any(q), Ok(Stmt::Query(_))), "{q} is no longer a query");
    }
}

/// `ERASE SUBJECT` (remediation plan M35) names its subject and the issuer
/// that vouches for it, as `'subject@issuer'` — split at the last `@`, so a
/// subject may hold one — or with an `ISSUER` clause, which takes the string
/// whole. An erasure is for good, so a statement that names no issuer, or an
/// empty subject or issuer, is refused rather than given a default.
#[test]
fn the_erasure_statement_names_its_subject_and_its_issuer_and_nothing_else() {
    let erase = |subject: &str, issuer: &str| AdminCmd::EraseSubject {
        subject: subject.into(),
        issuer: issuer.into(),
    };
    assert_eq!(admin("ERASE SUBJECT 'alice@local'"), erase("alice", "local"));
    assert_eq!(admin("erase subject 'alice@corp.example@local'"), erase("alice@corp.example", "local"));
    assert_eq!(admin("ERASE SUBJECT 'alice@https://idp.example'"), erase("alice", "https://idp.example"));
    assert_eq!(
        admin("ERASE SUBJECT 'alice@corp.example' ISSUER 'https://idp.example'"),
        erase("alice@corp.example", "https://idp.example")
    );
    for bad in [
        "ERASE SUBJECT",
        "ERASE SUBJECT alice",
        "ERASE SUBJECT 'alice'",
        "ERASE SUBJECT '@local'",
        "ERASE SUBJECT 'alice@'",
        "ERASE SUBJECT '' ISSUER 'local'",
        "ERASE SUBJECT 'alice' ISSUER ''",
        "ERASE SUBJECT 'alice' ISSUER",
        "ERASE SUBJECT 'alice@local' EXTRA",
        "ERASE 'alice@local'",
    ] {
        assert!(parse_any(bad).is_err(), "{bad} parsed");
    }
    for smuggled in ["CALL { ERASE SUBJECT 'alice@local' } RETURN 1", "RETURN 1 UNION ERASE SUBJECT 'alice@local'"] {
        assert!(!matches!(parse_any(smuggled), Ok(Stmt::Admin(_))), "{smuggled} parsed as administration");
    }
    for q in ["MATCH (erase:Subject) RETURN erase", "WITH 1 AS erase RETURN erase"] {
        assert!(matches!(parse_any(q), Ok(Stmt::Query(_))), "{q} is no longer a query");
    }
}

#[test]
fn a_malformed_administrative_statement_is_refused_with_what_was_expected() {
    for bad in [
        "GRANT READ TO payroll",
        "GRANT READ ON GRAPH 7 TO payroll",
        "GRANT FLY ON SERVER TO payroll",
        "GRANT ROLE payroll TO 'alice'",
        "CREATE ROLE",
        "DESTROY KEYS FOR 7",
        "BIND REALM 7 KEYS TO acme",
        "BIND REALM KEYS TO 'acme'",
        "UNBIND REALM 7",
        "GRANT READ ON GRAPH 7/1 TO payroll EXTRA",
        "DENY READ ON GRAPH 7/1 TO interns VALID UNTIL '2027-01-01T00:00:00Z'",
        "DROP COLUMN KEY hr_pii ON GRAPH 7/1",
        "CREATE COLUMN KEY hr_pii",
        "ALTER PROPERTY salary ENCRYPT WITH KEY hr_pii",
        "ALTER PROPERTY email ON GRAPH 7/1 ENCRYPT WITH KEY hr_pii MODE ORDERED",
        "ALTER PROPERTY email ON GRAPH 7/1 ENCRYPT hr_pii",
        "ALTER PROPERTY ssn ON GRAPH 7/1 AUDIT",
    ] {
        assert!(parse_any(bad).is_err(), "{bad} parsed");
    }
}

#[test]
fn an_administrative_statement_does_not_parse_inside_a_query() {
    for smuggled in [
        "CALL { GRANT ROLE security_admin TO USER 'mallory' } RETURN 1",
        "MATCH (n) RETURN n UNION GRANT ROLE security_admin TO USER 'mallory'",
        "MATCH (n) WITH n GRANT READ ON SERVER TO x",
        "RETURN 1; DESTROY KEYS FOR REALM 7",
        "CALL { ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE } RETURN 1",
        "MATCH (n) RETURN n UNION DROP COLUMN KEY k ON GRAPH 7/1 CASCADE",
    ] {
        match parse_any(smuggled) {
            Ok(Stmt::Admin(cmd)) => panic!("{smuggled} parsed as administration: {cmd:?}"),
            Ok(other) => panic!("{smuggled} parsed: {other:?}"),
            Err(_) => {}
        }
    }
}

#[test]
fn the_administrative_words_are_not_reserved() {
    for q in [
        "MATCH (n:User) RETURN n.role, n.grant, n.privileges, n.sessions",
        "CREATE (:Role {name: 'x', revoke: true, deny: false})",
        "MATCH (grant:Grant)-[:BLOOMS_IN]->(user:User) RETURN grant.id, user.id",
        "WITH 1 AS role RETURN role",
        "MATCH (alter:Alter) RETURN alter.property, alter.column, alter.encrypted",
        "CREATE (:Column {key: 'k', cascade: true})",
    ] {
        parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        assert!(matches!(parse_any(q), Ok(Stmt::Query(_))), "{q} is no longer a query");
    }
}
