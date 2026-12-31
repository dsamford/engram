//! A database's drop that waits for its second principal, filed in a build
//! that serves databases and approved in one that does not: refused, and
//! neither the request is spent nor anything of the database gone. In a build
//! that serves them the approval drops it, as
//! `a_dropped_database_is_gone_and_its_number_with_it` asks.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_authz::{AUTHZ_NS, PolicySnapshot, Principal, PrincipalParts, SessionPolicy};
use engram_bolt::{AdminCaller, AdminContext, AdminExecutor, AdminRefusal, AuditShare, NoAudit};
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Stmt, Value};
use engram_graph::{Graph, QueryResult};
use engram_key::{Namespace, Realm};
use engram_server::Served;
use engram_server::admin::{AdminOptions, Administration, Gone};
use engram_store::{NamespaceRegistry, NamespaceRole, Store, SystemWriteCap};

/// An in-memory store that seals at rest, with realm 7's key.
fn sealed_store() -> Store {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [7u8; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    ring.provision(Realm(7), 1_000).expect("the realm's key");
    Store::with_at_rest(engram_store::AtRest::new(ring, Arc::new(|| 1_000)))
}

/// A start's registry, of realm 7's namespaces 1 and 2, and its capability.
fn catalogue() -> (NamespaceRegistry, SystemWriteCap) {
    let mut registry = NamespaceRegistry::new();
    registry.declare(AUTHZ_NS, NamespaceRole::System).expect("declare");
    let cap = registry.mint_system_write().expect("the one capability");
    for ns in [1, 2] {
        registry.declare(Namespace(ns), NamespaceRole::TenantOverlay(Realm(7))).expect("declare");
    }
    (registry, cap)
}

/// A start over `store`: its administration, which has a second principal
/// wait where `dual_control`, the list read, and the drops a stop left gone
/// on with.
fn start(store: &Store, dual_control: bool) -> (Arc<Administration>, Arc<Served>) {
    engram_bolt::server::serve_databases_for_test(true);
    let (registry, cap) = catalogue();
    let served = Arc::new(Served::new(registry));
    let rows = store.clone();
    let admin = Administration::open(
        store.clone(),
        Arc::clone(&served),
        cap,
        PolicySnapshot::new(),
        AdminOptions {
            dual_control,
            ..AdminOptions::default()
        },
        Box::new(move |gone| {
            match gone {
                Gone::Namespace(r, n) => {
                    let _ = engram_graph::complete_namespace_drop(&rows, None, r, n, &[]);
                }
                Gone::Database(r, n) => {
                    let _ = engram_graph::database_info::complete_database_drop(&rows, None, r, n);
                }
                Gone::Realm(_) => {}
            }
        }),
    )
    .unwrap_or_else(|e| panic!("open: {e}"))
    .admin;
    served.databases().read(store, Some(&served.load())).expect("the list");
    assert_eq!(admin.finish_database_drops(2_000), Vec::<String>::new());
    (admin, served)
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

/// `src`, run by `p` in a session of namespace 1 of realm 7.
fn run(admin: &Administration, p: &Principal, src: &str) -> Result<QueryResult, AdminRefusal> {
    let Ok(Stmt::Admin(cmd)) = engram_cypher::parse_any(src) else {
        panic!("{src}: no administrative statement");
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
    let mut cx = AdminContext::new(caller, &NoAudit, &mut tickets).at_home(Some((Realm(7), Namespace(1))));
    admin.execute(&mut cx, &cmd)
}

fn must(admin: &Administration, p: &Principal, src: &str) -> QueryResult {
    run(admin, p, src).unwrap_or_else(|e| panic!("{src}: {}: {}", e.code, e.message))
}

fn number(served: &Served, name: &str) -> Option<Namespace> {
    served.databases().find(Realm(7), Namespace(1), name).map(|d| d.number)
}

/// A node of its own on the graph under `number`.
fn fill(store: &Store, number: Namespace) {
    Graph::new(store.clone(), Realm(7), number)
        .create_node(&["Crate".to_string()], &BTreeMap::new())
        .expect("a node");
}

fn destroyed(store: &Store, number: Namespace) -> bool {
    store.at_rest().expect("sealed").ring().is_namespace_dropped(Realm(7), number).expect("the key table")
}

#[test]
fn its_approval_is_refused_and_spends_nothing() {
    let store = sealed_store();
    let (admin, served) = start(&store, true);
    must(&admin, &tad(), "CREATE DATABASE harbor");
    let harbor = number(&served, "harbor").expect("listed");
    fill(&store, harbor);
    must(&admin, &tad(), "DROP DATABASE harbor");
    engram_bolt::server::serve_databases_for_test(false);

    let kate = principal("kate", &[], &["key_admin"]);
    let listed = must(&admin, &kate, "SHOW REQUESTS").rows;
    let Some(Value::Str(id)) = listed.first().and_then(|r| r.first()) else {
        panic!("a request is listed: {listed:?}");
    };
    // Whoever may approve it elsewhere, and as often as they ask.
    let tess = principal("tess", &[7], &["tenant_admin:7"]);
    for second in [&tess, &kate, &tess] {
        let told = run(&admin, second, &format!("APPROVE REQUEST '{id}'")).map(|answer| answer.rows);
        assert_eq!(number(&served, "harbor"), Some(harbor), "a build that serves no databases dropped one on an approval");
        let told = told.expect_err("the approval of a drop this build does not carry out");
        assert_eq!(told.code, "Neo.ClientError.Statement.NotSupported", "{}", told.message);
        assert!(told.message.contains("serves no databases") && !told.message.contains("harbor"), "{}", told.message);
        assert!(!destroyed(&store, harbor), "a refused approval took the database's key");
        assert!(store.may_hold_namespace(Realm(7), harbor), "a refused approval took the database's rows");
        assert_eq!(must(&admin, &kate, "SHOW REQUESTS").rows, listed, "a refused approval spent the request");
    }
    // The control: in the build that filed it the same approval carries it out.
    engram_bolt::server::serve_databases_for_test(true);
    must(&admin, &tess, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(number(&served, "harbor"), None);
    assert!(destroyed(&store, harbor), "an approved drop left the key");
}
