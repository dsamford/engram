//! `STOP DATABASE`, `START DATABASE` and `ALTER DATABASE … SET ACCESS`: who
//! may, what is told, what is listed after, and that the next start finds a
//! database as it was left.

use std::sync::{Arc, Mutex};

use engram_audit::AuditEvent;
use engram_authz::{AUTHZ_NS, PolicySnapshot, Principal, PrincipalParts, SessionPolicy};
use engram_bolt::{
    AdminCaller, AdminContext, AdminExecutor, AdminRefusal, AuditRefused, AuditShare, AuditSink, AuditTicket,
};
use engram_cypher::{AdminCmd, Stmt, Value};
use engram_graph::QueryResult;
use engram_key::{Namespace, Realm};
use engram_server::Served;
use engram_server::admin::{AdminOptions, Administration};
use engram_server::databases::{Databases, State};
use engram_store::{NamespaceRegistry, NamespaceRole, Store};

const FORBIDDEN: &str = "Neo.ClientError.Security.Forbidden";
const NOT_FOUND: &str = "Neo.ClientError.Database.DatabaseNotFound";

/// What went on the record, or a trail that takes nothing.
#[derive(Default)]
struct Trail {
    taken: Mutex<Vec<String>>,
    full: bool,
    /// Takes no record of this act.
    refuses: Option<&'static str>,
}

impl AuditSink for Trail {
    fn record(
        &self,
        _: u64,
        _: Realm,
        _: Option<&Principal>,
        event: AuditEvent,
    ) -> Result<Option<AuditTicket>, AuditRefused> {
        if self.full || self.refuses.is_some_and(|act| format!("{event:?}").contains(act)) {
            return Err(AuditRefused);
        }
        self.taken.lock().expect("the trail").push(format!("{event:?}"));
        Ok(None)
    }
}

/// An administration of realm 7's namespaces 1 and 2, whose administrator is
/// tad, and of realm 8's namespace 1.
fn administration(store: &Store) -> (Arc<Administration>, Arc<Served>) {
    administration_of(store, AdminOptions::default())
}

/// The same, run by `options`.
fn administration_of(store: &Store, options: AdminOptions) -> (Arc<Administration>, Arc<Served>) {
    engram_bolt::server::serve_databases_for_test(true);
    let mut registry = NamespaceRegistry::new();
    registry.declare(AUTHZ_NS, NamespaceRole::System).expect("declare");
    let cap = registry.mint_system_write().expect("the one capability");
    for (realm, ns) in [(7, 1), (7, 2), (8, 1)] {
        registry.declare(Namespace(ns), NamespaceRole::TenantOverlay(Realm(realm))).expect("declare");
    }
    let served = Arc::new(Served::new(registry));
    let loaded = Administration::open(
        store.clone(),
        Arc::clone(&served),
        cap,
        PolicySnapshot::new(),
        options,
        Box::new(|_| {}),
    )
    .unwrap_or_else(|e| panic!("open: {e}"));
    (loaded.admin, served)
}

fn principal(subject: &str, realms: &[u32], roles: &[&str]) -> Principal {
    Principal::new(PrincipalParts {
        subject: subject.into(),
        issuer: "local".into(),
        realms: realms.iter().map(|r| Realm(*r)).collect(),
        roles: roles.iter().map(|r| r.to_string()).collect(),
        authenticated_at_ms: 1_000,
        ..PrincipalParts::default()
    })
}

fn tad() -> Principal {
    principal("tad", &[7], &["tenant_admin:7"])
}

/// `src`, run by `p` in a session of `home`, recorded on `trail`.
fn run_on(
    trail: &Trail,
    admin: &Administration,
    p: &Principal,
    home: Option<(u32, u32)>,
    src: &str,
) -> Result<QueryResult, AdminRefusal> {
    let cmd: AdminCmd = match engram_cypher::parse_any(src) {
        Ok(Stmt::Admin(cmd)) => cmd,
        other => panic!("{src}: {other:?}"),
    };
    let policy = SessionPolicy::compile(p, &admin.policy().load(), 2_000).expect("a policy");
    let mut tickets = Vec::new();
    let caller = AdminCaller {
        connection: 1,
        principal: p,
        policy: &policy,
        now_ms: 2_000,
        tls: true,
        loopback: true,
        statement: [0; 32],
        realm: Realm(7),
        share: AuditShare::Realm(Realm(7)),
    };
    let mut cx = AdminContext::new(caller, trail, &mut tickets).at_home(home.map(|(r, n)| (Realm(r), Namespace(n))));
    admin.execute(&mut cx, &cmd)
}

fn run(admin: &Administration, p: &Principal, home: (u32, u32), src: &str) -> Result<QueryResult, AdminRefusal> {
    run_on(&Trail::default(), admin, p, Some(home), src)
}

fn must(admin: &Administration, p: &Principal, home: (u32, u32), src: &str) -> QueryResult {
    run(admin, p, home, src).unwrap_or_else(|e| panic!("{src}: {}: {}", e.code, e.message))
}

/// What `src` is refused with, or `None`.
fn told(admin: &Administration, p: &Principal, home: (u32, u32), src: &str) -> Option<(String, String)> {
    run(admin, p, home, src).err().map(|e| (e.code.to_string(), e.message))
}

/// The value of `column` for the database `name`, in what `src` lists.
fn listed(admin: &Administration, name: &str, src: &str, column: &str) -> Value {
    let listing = must(admin, &tad(), (7, 1), src);
    let at = |c: &str| listing.columns.iter().position(|x| x == c).unwrap_or_else(|| panic!("{src} has no column {c}"));
    let named = Value::Str(name.into());
    let row = listing.rows.iter().find(|r| r[at("name")] == named).unwrap_or_else(|| panic!("{src} lists no {name}"));
    row[at(column)].clone()
}

fn shown(admin: &Administration, column: &str) -> String {
    match listed(admin, "harbor", "SHOW DATABASES", column) {
        Value::Str(s) => s,
        other => panic!("{column}: {other:?}"),
    }
}

/// What a start over `store` finds of harbor.
fn after_a_start(store: &Store) -> (State, bool) {
    let list = Databases::default();
    list.read(store, None).expect("read");
    let d = list.find(Realm(7), Namespace(1), "harbor").expect("a stopped database keeps its name");
    (d.state, d.read_only)
}

#[test]
fn it_is_as_it_was_left_after_a_start() {
    let store = Store::new();
    let (admin, _) = administration(&store);
    must(&admin, &tad(), (7, 1), "CREATE DATABASE harbor");
    for (src, status, access, left) in [
        ("STOP DATABASE harbor", "offline", "read-write", (State::Stopped, false)),
        ("STOP DATABASE Harbor", "offline", "read-write", (State::Stopped, false)),
        ("ALTER DATABASE harbor SET ACCESS READ ONLY", "offline", "read-only", (State::Stopped, true)),
        ("START DATABASE harbor", "online", "read-only", (State::Online, true)),
        ("ALTER DATABASE harbor SET ACCESS READ WRITE", "online", "read-write", (State::Online, false)),
    ] {
        must(&admin, &tad(), (7, 1), src);
        assert_eq!(shown(&admin, "currentStatus"), status, "{src}");
        assert_eq!(shown(&admin, "access"), access, "{src}");
        assert_eq!(after_a_start(&store), left, "the next start forgot a change: {src}");
    }
    // A stopped one is dropped, and its name is free, as an online one's.
    must(&admin, &tad(), (7, 1), "STOP DATABASE harbor");
    let taken = told(&admin, &tad(), (7, 1), "CREATE DATABASE harbor").map(|t| t.0);
    assert_eq!(taken.as_deref(), Some("Neo.ClientError.Database.ExistingDatabaseFound"));
}

#[test]
fn who_may_not_change_one_learns_nothing_of_the_names() {
    let store = Store::new();
    let (admin, _) = administration(&store);
    must(&admin, &tad(), (7, 1), "CREATE DATABASE harbor");
    must(&admin, &tad(), (7, 1), "CREATE ROLE clerks FOR REALM 7");
    must(&admin, &tad(), (7, 1), "GRANT WRITE ON GRAPH 7/1 DATABASE harbor TO clerks");
    let rita = principal("rita", &[7], &["clerks"]);
    let boss = principal("boss", &[8], &["tenant_admin:8"]);
    for who in [&rita, &boss] {
        for (words, rest) in [("STOP DATABASE", ""), ("START DATABASE", ""), ("ALTER DATABASE", " SET ACCESS READ ONLY")] {
            let of = |name: &str| told(&admin, who, (7, 1), &format!("{words} {name}{rest} ON GRAPH 7/1"));
            let there = of("harbor");
            assert_eq!(there.as_ref().map(|t| t.0.as_str()), Some(FORBIDDEN), "{words}");
            assert!(there.as_ref().is_some_and(|t| t.1.contains("may not change databases")), "{words}: {there:?}");
            for name in ["quarry", "neo4j"] {
                assert_eq!(of(name), there, "a session without the right is told whether a name is taken: {words}");
            }
        }
    }
    assert_eq!(after_a_start(&store), (State::Online, false));
    // The control: whoever has the right is answered each of them.
    for (words, rest) in [("STOP DATABASE", ""), ("START DATABASE", ""), ("ALTER DATABASE", " SET ACCESS READ ONLY")] {
        must(&admin, &tad(), (7, 1), &format!("{words} harbor{rest} ON GRAPH 7/1"));
    }
}

#[test]
fn what_is_not_there_is_not_changed() {
    let store = Store::new();
    let (admin, _) = administration(&store);
    must(&admin, &tad(), (7, 2), "CREATE DATABASE quarry");
    let code = |src: &str| told(&admin, &tad(), (7, 1), src).map(|t| t.0);
    for name in ["quarry", "orchard"] {
        assert_eq!(code(&format!("STOP DATABASE {name}")).as_deref(), Some(NOT_FOUND), "another namespace's is changed from here");
    }
    assert_eq!(code("ALTER DATABASE orchard SET ACCESS READ ONLY").as_deref(), Some(NOT_FOUND));
    assert_eq!(code("ALTER DATABASE orchard IF EXISTS SET ACCESS READ ONLY"), None);
    for (name, why) in [("neo4j", "is the namespace's home database"), ("system", "has no graph")] {
        for q in [format!("STOP DATABASE {name}"), format!("ALTER DATABASE {name} SET ACCESS READ ONLY")] {
            let said = told(&admin, &tad(), (7, 1), &q);
            assert!(said.as_ref().is_some_and(|t| t.1.contains(why)), "{q} was carried out, or refused otherwise: {said:?}");
        }
    }
    // The control: from its own namespace it is changed.
    for q in ["STOP DATABASE quarry", "ALTER DATABASE quarry SET ACCESS READ ONLY"] {
        must(&admin, &tad(), (7, 2), q);
    }
}

#[test]
fn a_change_is_on_the_record_before_it_is_made() {
    let store = Store::new();
    let (admin, served) = administration(&store);
    must(&admin, &tad(), (7, 1), "CREATE DATABASE harbor");
    let full = Trail {
        full: true,
        ..Trail::default()
    };
    let off = run_on(&full, &admin, &tad(), Some((7, 1)), "STOP DATABASE harbor").expect_err("off the record");
    assert_eq!(off.code, "Neo.TransientError.General.AuditUnavailable", "{}", off.message);
    assert_eq!(
        (shown(&admin, "currentStatus").as_str(), after_a_start(&store).0),
        ("online", State::Online),
        "a database was stopped and it is not on the record"
    );
    let trail = Trail::default();
    run_on(&trail, &admin, &tad(), Some((7, 1)), "STOP DATABASE harbor").expect("stopped");
    let taken = trail.taken.lock().expect("the trail").join("\n");
    let id = served.databases().find(Realm(7), Namespace(1), "harbor").expect("listed").identity();
    assert!(taken.contains("STOP DATABASE") && taken.contains(&id), "{taken}");
    assert!(!taken.contains("harbor"), "the record holds a database's name: {taken}");
}

/// A `CREATE OR REPLACE` whose second act cannot go on the record has dropped
/// the old database by then, and its refusal says so.
#[test]
fn a_replacement_that_cannot_be_recorded_says_what_is_gone() {
    let store = Store::new();
    // On one principal's word: with two, the drop would only be asked for.
    let options = AdminOptions {
        dual_control: false,
        ..AdminOptions::default()
    };
    let (admin, served) = administration_of(&store, options);
    must(&admin, &tad(), (7, 1), "CREATE DATABASE harbor");
    let trail = Trail {
        refuses: Some("CREATE DATABASE"),
        ..Trail::default()
    };
    let told = run_on(&trail, &admin, &tad(), Some((7, 1)), "CREATE OR REPLACE DATABASE harbor").expect_err("off the record");
    assert!(served.databases().find(Realm(7), Namespace(1), "harbor").is_none(), "the control: the old one is dropped");
    let says = "The database there was is dropped, and the new one was not made: run CREATE DATABASE";
    assert!(told.message.contains(says), "{}", told.message);
    must(&admin, &tad(), (7, 1), "CREATE DATABASE harbor");
}

/// The columns a `YIELD` reaches and a listing without one does not show.
#[test]
fn a_yield_reaches_the_identity_and_when_it_was_made() {
    let store = Store::new();
    let (admin, served) = administration(&store);
    must(&admin, &tad(), (7, 1), "CREATE DATABASE harbor");
    let plain = must(&admin, &tad(), (7, 1), "SHOW DATABASES");
    assert_eq!(plain.columns.len(), 13, "{:?}", plain.columns);
    let d = served.databases().find(Realm(7), Namespace(1), "harbor").expect("listed");
    let all = "SHOW DATABASES YIELD *";
    assert_eq!(listed(&admin, "harbor", all, "databaseID"), Value::Str(d.identity()));
    assert_eq!(listed(&admin, "harbor", all, "creationTime"), d.made_at());
    assert_eq!(listed(&admin, "neo4j", all, "databaseID"), Value::Null);
    let everything = must(&admin, &tad(), (7, 1), all);
    assert!(everything.rows.iter().all(|r| r.len() == everything.columns.len()), "a row is not as wide as its columns");
    let rows = format!("{:?}", everything.rows);
    assert!(!rows.contains(&d.number.0.to_string()), "a listing gives a database's number: {rows}");
}
