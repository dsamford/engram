#![allow(clippy::disallowed_methods)]
//! `DROP DATABASE`: who may, on whose word, what is left, and what a stop in
//! the middle of it leaves to the next start. And the two other ways a
//! database goes: `CREATE OR REPLACE` over it, and `DROP NAMESPACE` of one
//! whose row cannot be read.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_authz::{AUTHZ_NS, PolicySnapshot, Principal, PrincipalParts, SessionPolicy};
use engram_bolt::{AdminCaller, AdminContext, AdminExecutor, AdminRefusal, AuditShare, NoAudit};
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Stmt, Value};
use engram_graph::{Graph, QueryResult};
use engram_key::{Kind, Namespace, Partition, Realm};
use engram_server::Served;
use engram_server::admin::{AdminOptions, Administration, Gone};
use engram_server::databases::{Databases, FIRST_NUMBER, MOST_DROPPED, NewDatabase};
use engram_store::{
    NamespaceRegistry, NamespaceRole, Store, StoredValue, SystemWrite, SystemWriteCap, system_commit,
};

const NOT_FOUND: &str = "Neo.ClientError.Database.DatabaseNotFound";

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
fn nothing_of_it_is_left_and_its_neighbour_is_whole() {
    for (store, how) in [(sealed_store(), "sealed"), (Store::new(), "in the clear")] {
        let (admin, served) = start(&store, false);
        must(&admin, &tad(), "CREATE DATABASE harbor");
        must(&admin, &tad(), "CREATE DATABASE quarry");
        let harbor = number(&served, "harbor").expect("listed");
        let quarry = number(&served, "quarry").expect("listed");
        fill(&store, harbor);
        fill(&store, quarry);

        must(&admin, &tad(), "DROP DATABASE harbor");
        assert_eq!(number(&served, "harbor"), None, "{how}");
        assert!(served.databases().hides(Realm(7), harbor), "a dropped database's number is open ({how})");
        if store.at_rest().is_some() {
            assert!(destroyed(&store, harbor), "a dropped database's key is live");
            assert!(!destroyed(&store, quarry), "a drop destroyed a neighbour's key");
        }
        store.seal();
        store.compact();
        assert!(!store.may_hold_namespace(Realm(7), harbor), "a dropped database's rows are held ({how})");
        assert!(store.may_hold_namespace(Realm(7), quarry), "a drop took a neighbour's rows ({how})");
        assert_eq!(number(&served, "quarry"), Some(quarry), "{how}");

        // The same name again is another database, with nothing in it.
        must(&admin, &tad(), "CREATE DATABASE harbor");
        let again = number(&served, "harbor").expect("listed");
        assert_ne!(again, harbor, "a new database was given a dropped one's number ({how})");
        assert!(!store.may_hold_namespace(Realm(7), again), "{how}");

        // The next start knows all of it.
        let (_, served) = start(&store, false);
        assert_eq!(number(&served, "harbor"), Some(again), "{how}");
        assert!(served.databases().hides(Realm(7), harbor), "a dropped database's number is open ({how})");
        assert_eq!(served.databases().unfinished(), Vec::new(), "a finished drop is not settled ({how})");
    }
}

/// A database is not destroyed for one that is then refused: where the
/// namespace has more than it may, or has one that is closed, `CREATE OR
/// REPLACE` is refused while the one there is still stands.
#[test]
fn none_is_dropped_for_one_that_cannot_be_made() {
    for dual_control in [false, true] {
        let store = sealed_store();
        let (admin, _) = start(&store, dual_control);
        must(&admin, &tad(), "CREATE DATABASE harbor");
        must(&admin, &tad(), "CREATE DATABASE quarry");
        // The control: where there is room it is answered.
        must(&admin, &tad(), "CREATE OR REPLACE DATABASE quarry");

        // The next start gives a namespace room for one.
        let (admin, served) = start(&store, dual_control);
        served.databases().set_most(1);
        let harbor = number(&served, "harbor").expect("listed");
        let full = run(&admin, &tad(), "CREATE OR REPLACE DATABASE harbor").expect_err("a namespace past its bound");
        assert_eq!(full.code, "Neo.ClientError.Database.DatabaseLimitReached");
        assert_eq!(number(&served, "harbor"), Some(harbor), "a database was dropped for one that was refused");

        // And one with a closed one beside it.
        let (registry, cap) = catalogue();
        let beside = if harbor.0 == FIRST_NUMBER { FIRST_NUMBER + 1 } else { FIRST_NUMBER };
        system_commit(&store, &registry, &cap, AUTHZ_NS, vec![row(beside, 9, 1, 1_000, "meadow")]).expect("planted");
        let (admin, served) = start(&store, dual_control);
        assert!(served.databases().is_closed(Realm(7), Namespace(beside)), "the control: a closed one beside it");
        let closed = run(&admin, &tad(), "CREATE OR REPLACE DATABASE harbor").expect_err("a namespace with a closed one");
        assert!(closed.message.contains("a database of this namespace is closed"), "{}", closed.message);
        assert_eq!(number(&served, "harbor"), Some(harbor), "a database was dropped for one that was refused");
        assert!(!destroyed(&store, harbor), "a database was dropped for one that was refused");
    }
}

#[test]
fn it_waits_for_a_second_principal() {
    let store = sealed_store();
    let (admin, served) = start(&store, true);
    must(&admin, &tad(), "CREATE DATABASE harbor");
    let harbor = number(&served, "harbor").expect("listed");
    for (src, how) in [("DROP DATABASE harbor", "dropped"), ("CREATE OR REPLACE DATABASE harbor", "replaced")] {
        // One of the two is filed; the second asking finds it.
        if how == "replaced" {
            let said = run(&admin, &tad(), src).expect_err("the same drop is asked for already");
            assert!(said.message.contains("already requested"), "{}", said.message);
        } else {
            must(&admin, &tad(), src);
        }
        assert_eq!(number(&served, "harbor"), Some(harbor), "a database was {how} on one principal's word");
        assert!(!destroyed(&store, harbor), "a database was {how} on one principal's word");
    }
    let requests = must(&admin, &principal("kate", &[], &["key_admin"]), "SHOW REQUESTS");
    let Some(Value::Str(id)) = requests.rows.first().and_then(|r| r.first()) else {
        panic!("a request is listed: {requests:?}");
    };
    let approve = format!("APPROVE REQUEST '{id}'");
    // Not by who asked, and not by another realm's administrator.
    for (p, why) in [
        (tad(), "never by the one who made it"),
        (principal("boss", &[8], &["tenant_admin:8"]), "this session may not approve"),
    ] {
        let said = run(&admin, &p, &approve).expect_err("a database's drop was approved by somebody who may not");
        assert!(said.message.contains(why), "refused for another reason than `{why}`: {}", said.message);
        assert_eq!(number(&served, "harbor"), Some(harbor));
    }
    must(&admin, &principal("tess", &[7], &["tenant_admin:7"]), &approve);
    assert_eq!(number(&served, "harbor"), None);
    assert!(destroyed(&store, harbor), "an approved drop left the key");
}

#[test]
fn who_may_not_drop_one_learns_nothing_of_the_names() {
    let store = sealed_store();
    let (admin, served) = start(&store, false);
    must(&admin, &tad(), "CREATE DATABASE harbor");
    let rita = principal("rita", &[7], &[]);
    let told = |src: &str| run(&admin, &rita, src).err().map(|e| (e.code, e.message));
    let there = told("DROP DATABASE harbor");
    assert!(
        there.as_ref().is_some_and(|(_, why)| why.contains("may not drop databases")),
        "a database was dropped by somebody who may not, or refused for another reason: {there:?}"
    );
    assert_eq!(there, told("DROP DATABASE orchard"), "a session without the right is told whether a name is taken");
    assert_eq!(there, told("DROP DATABASE orchard IF EXISTS"), "a session without the right is told whether a name is taken");
    assert!(number(&served, "harbor").is_some());

    let code = |src: &str| run(&admin, &tad(), src).err().map(|e| e.code);
    assert_eq!(code("DROP DATABASE orchard"), Some(NOT_FOUND));
    assert_eq!(code("DROP DATABASE orchard IF EXISTS"), None);
    for home in ["DROP DATABASE neo4j", "DROP DATABASE system"] {
        let said = run(&admin, &tad(), home).expect_err("it was carried out");
        assert!(said.message.contains("are not dropped by this statement"), "{home}: {}", said.message);
    }
    // The control: whoever has the right drops it by the same words.
    must(&admin, &tad(), "DROP DATABASE harbor");
    assert!(number(&served, "harbor").is_none());
}

/// The two ways a start finds a drop to go on with: a stop after the list
/// said so, and a release that dropped the home and knows nothing of its
/// databases.
#[test]
fn a_drop_a_stop_left_is_finished_by_the_next_start() {
    for how in ["a stop", "a release that does not know of them"] {
        let store = sealed_store();
        let (registry, cap) = catalogue();
        let list = Databases::default();
        let new = NewDatabase {
            realm: Realm(7),
            home: Namespace(1),
            name: "harbor",
            now_ms: 1_000,
        };
        let made = list
            .make(&store, &registry, &cap, new, &mut |b| {
                b.fill(3);
                Ok(())
            })
            .expect("made");
        fill(&store, made.number);
        if how == "a stop" {
            list.begin_drop(&store, &registry, &cap, Realm(7), made.number, 1_500).expect("begun");
        } else {
            store
                .at_rest()
                .expect("sealed")
                .drop_namespace(Realm(7), Namespace(1), &[])
                .expect("the home is dropped");
        }
        assert!(!destroyed(&store, made.number), "the control: its key is live");
        let (_, served) = start(&store, true);
        assert_eq!(number(&served, "harbor"), None, "{how}");
        assert!(destroyed(&store, made.number), "a drop is not gone on with at the next start: {how}");
        assert!(served.databases().hides(Realm(7), made.number), "{how}");
    }
}

/// Where nothing is sealed there is no key to destroy, and the rows are what
/// is left: a drop a stop left stays unfinished at each start until none is
/// held.
#[test]
fn a_drop_in_the_clear_is_not_done_while_its_rows_are_held() {
    let store = Store::new();
    let (registry, cap) = catalogue();
    let list = Databases::default();
    let new = NewDatabase {
        realm: Realm(7),
        home: Namespace(1),
        name: "harbor",
        now_ms: 1_000,
    };
    let made = list
        .make(&store, &registry, &cap, new, &mut |b| {
            b.fill(3);
            Ok(())
        })
        .expect("made");
    fill(&store, made.number);
    list.begin_drop(&store, &registry, &cap, Realm(7), made.number, 1_500).expect("begun");

    let (_, served) = start(&store, false);
    assert!(store.may_hold_namespace(Realm(7), made.number), "the control: its rows are held");
    assert_eq!(
        served.databases().unfinished(),
        [(Realm(7), made.number)],
        "a drop is said to be done while its rows are held"
    );
    store.seal();
    store.compact();
    assert!(!store.may_hold_namespace(Realm(7), made.number), "a start did not ask for a dropped database's rows to go");
    let (_, served) = start(&store, false);
    assert_eq!(served.databases().unfinished(), Vec::new(), "a finished drop is not settled");
    assert!(served.databases().hides(Realm(7), made.number));
}

/// `src`, run on `graph` as a session's statement outside a transaction is.
fn stated(graph: &Graph, src: &str) -> Result<QueryResult, engram_graph::RunError> {
    let stmt = engram_cypher::parse_any(src).unwrap_or_else(|e| panic!("{src}: {e:?}"));
    engram_graph::run_stmt(graph, &stmt, BTreeMap::new())
}

/// A statement under way as its database is dropped, with a commit for each
/// of its batches, and one begun after on a graph a session still holds:
/// neither lands a row behind the drop, and none is left on either store.
#[test]
fn a_statement_under_way_lands_nothing_behind_the_drop() {
    for store in [Store::new(), sealed_store()] {
        let (admin, served) = start(&store, false);
        must(&admin, &tad(), "CREATE DATABASE harbor");
        let harbor = number(&served, "harbor").expect("listed");
        let graph = Arc::new(Graph::new(store.clone(), Realm(7), harbor));
        let writer = {
            let graph = Arc::clone(&graph);
            std::thread::spawn(move || {
                let batches = "UNWIND range(1, 200000) AS i CALL { WITH i CREATE (:Crate {n: i}) } IN TRANSACTIONS OF 10 ROWS";
                stated(&graph, batches).map(drop)
            })
        };
        // Its first batches have landed; most are still to come.
        while !store.may_hold_namespace(Realm(7), harbor) {
            assert!(!writer.is_finished(), "the control: the statement ended with nothing written");
            std::thread::yield_now();
        }
        must(&admin, &tad(), "DROP DATABASE harbor");
        let ended = writer.join().expect("the writer");
        assert!(ended.is_err(), "a statement's batches went on landing behind the drop of its database");
        assert!(stated(&graph, "CREATE (:Crate {n: 0})").is_err(), "a statement wrote to a dropped database");
        drop(graph);
        store.seal();
        store.compact();
        assert!(!store.may_hold_namespace(Realm(7), harbor), "a dropped database's rows are held");
    }
}

/// Past its realm's bound for a day a drop is refused, with when the next may
/// be, and `CREATE OR REPLACE` before it has destroyed anything; a key
/// administrator's drop of the home is not held.
#[test]
fn past_the_bound_of_a_day_nothing_is_destroyed() {
    let store = sealed_store();
    let (admin, served) = start(&store, false);
    served.databases().set_drops(1, 60);
    for name in ["harbor", "quarry"] {
        must(&admin, &tad(), &format!("CREATE DATABASE {name}"));
    }
    let quarry = number(&served, "quarry").expect("listed");
    must(&admin, &tad(), "CREATE OR REPLACE DATABASE harbor");
    for src in ["DROP DATABASE quarry", "CREATE OR REPLACE DATABASE quarry"] {
        let told = run(&admin, &tad(), src).expect_err("one drop too many in a day");
        assert_eq!(told.code, "Neo.ClientError.Database.DatabaseLimitReached", "{src}: {}", told.message);
        assert!(told.message.contains("1970-01-02T00:00:02"), "when the next may be: {}", told.message);
        assert_eq!(number(&served, "quarry"), Some(quarry), "a drop past the bound took the database: {src}");
        assert!(!destroyed(&store, quarry), "a drop past the bound took the database: {src}");
    }
    must(&admin, &principal("kate", &[], &["key_admin"]), "DROP NAMESPACE 1 FOR REALM 7");
    assert!(destroyed(&store, quarry), "a home's drop was held to its realm's bound");
}

/// The keys of a realm go by one act, and its databases leave the list the
/// server asks with them, before the next start.
#[test]
fn a_shredded_realm_has_no_database() {
    let store = sealed_store();
    let (admin, served) = start(&store, false);
    must(&admin, &tad(), "CREATE DATABASE harbor");
    let harbor = number(&served, "harbor").expect("listed");
    must(&admin, &principal("kate", &[], &["key_admin"]), "DESTROY KEYS FOR REALM 7");
    assert_eq!(number(&served, "harbor"), None, "a shredded realm still lists its databases");
    assert!(served.databases().hides(Realm(7), harbor), "a dropped database's number is open");
}

/// A start over a store with no database in it reads, and writes nothing:
/// such a store is as an older release left it.
#[test]
fn a_start_that_finds_no_database_commits_nothing() {
    for (store, how) in [(sealed_store(), "sealed"), (Store::new(), "in the clear")] {
        let (registry, cap) = catalogue();
        let before = store.now_ts();
        let list = Databases::default();
        list.read(&store, Some(&registry)).expect("read");
        assert_eq!(list.unfinished(), Vec::new(), "{how}");
        list.settle(&store, &registry, &cap, 2_000, true).expect("settled");
        assert_eq!(store.now_ts(), before, "a start that finds no database wrote to the store ({how})");

        // And by the way a server goes, once its administration is open.
        let (admin, served) = start(&store, false);
        let before = store.now_ts();
        served.databases().read(&store, Some(&served.load())).expect("read");
        assert_eq!(admin.finish_database_drops(2_000), Vec::<String>::new());
        assert_eq!(store.now_ts(), before, "a start that finds no database wrote to the store ({how})");
    }
}

/// A row of the list, byte by byte: its key and its value.
fn row(number: u32, form: u8, state: u8, since_ms: u64, name: &str) -> SystemWrite {
    let body = [&[1u8][..], &7u32.to_be_bytes(), &1u32.to_be_bytes(), &number.to_be_bytes()].concat();
    let value = [&[form][..], &[0u8; 16], &[state, 0], &since_ms.to_be_bytes(), name.as_bytes()].concat();
    SystemWrite::Put {
        kind: Kind::DATABASE,
        partition: Partition(0),
        body,
        value: StoredValue::Plain(value),
    }
}

#[test]
fn a_closed_one_is_dropped_by_its_number_and_its_namespace_goes_on() {
    for store in [sealed_store(), Store::new()] {
        let (registry, cap) = catalogue();
        system_commit(&store, &registry, &cap, AUTHZ_NS, vec![row(FIRST_NUMBER + 4, 9, 1, 1_000, "harbor")]).expect("planted");
        let (admin, served) = start(&store, false);
        assert!(served.databases().is_closed(Realm(7), Namespace(FIRST_NUMBER + 4)), "the control: it is closed");
        let none = run(&admin, &tad(), "CREATE DATABASE quarry").expect_err("the control: its namespace takes none");
        assert!(none.message.contains("a database of this namespace is closed"), "{}", none.message);
        let by_number = format!("DROP NAMESPACE {} FOR REALM 7", FIRST_NUMBER + 4);
        let theirs = run(&admin, &tad(), &by_number).expect_err("a closed database was dropped by who is no key administrator");
        assert_eq!(theirs.code, "Neo.ClientError.Security.Forbidden", "{}", theirs.message);
        let dropped = run(&admin, &principal("kate", &[], &["key_admin"]), &by_number);
        assert!(dropped.is_ok(), "a closed database cannot be dropped: {dropped:?}");
        assert!(served.databases().hides(Realm(7), Namespace(FIRST_NUMBER + 4)));
        let made = run(&admin, &tad(), "CREATE DATABASE quarry");
        assert!(made.is_ok(), "a namespace takes no database after its closed one was dropped: {made:?}");
        let (_, served) = start(&store, false);
        assert!(number(&served, "quarry").is_some());
        assert_eq!(served.databases().count(), (1, 0));
    }
}

#[test]
fn the_rows_of_dropped_databases_are_bounded() {
    let store = Store::new();
    let (registry, cap) = catalogue();
    let more = 5;
    let rows = (0..(MOST_DROPPED + more) as u32).map(|i| row(FIRST_NUMBER + i, 1, 4, 1_000 + u64::from(i), "")).collect();
    system_commit(&store, &registry, &cap, AUTHZ_NS, rows).expect("planted");
    let list = Databases::default();
    list.read(&store, None).expect("read");
    list.settle(&store, &registry, &cap, 9_000, true).expect("settled");
    let after = Databases::default();
    after.read(&store, None).expect("read");
    for list in [&list, &after] {
        let kept = (0..(MOST_DROPPED + more) as u32)
            .filter(|i| list.hides(Realm(7), Namespace(FIRST_NUMBER + i)))
            .collect::<Vec<_>>();
        assert_eq!(kept.len(), MOST_DROPPED, "the rows of dropped databases have no bound");
        assert_eq!(kept.first(), Some(&(more as u32)), "a newer drop's row was let go of before an older one's");
    }
}
