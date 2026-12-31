#![allow(clippy::disallowed_methods)]
//! A COMMIT THAT HAD ASKED WHETHER ITS GRAPH GOES BEFORE THE DROP'S MARK IS NOT
//! STOPPED BY IT, AND LEAVES NOTHING READABLE BEHIND THE DROP.
//!
//! The whole `DROP DATABASE` runs inside the commit, on its own thread, at each of
//! the places it can fall between that question and the commit's end:
//!
//! * before its rows are sealed: they are sealed no more, and it is refused;
//! * when they are sealed and not in the log yet: they are written under a key that
//!   is destroyed;
//! * when they are published: the same.
//!
//! On a store that is encrypted no file ever holds a value of it that can be read.
//! On one in the clear the log does, until the purge the drop asked for: that one
//! takes this commit's rows too, though they came after the drop.
//!
//! What lands when that purge is done, or when the drop found nothing to purge, waits
//! for one of its own: the server's clock looks at each drop until nothing stands on
//! the database, and at its rows after that. What stands is said by the test here, as
//! the server's statements say it there.
//!
//! The first place is the clock a new sealer is given, the second the walk a commit
//! older than the commit window makes again, the third the graph's commit window
//! hook. A graph says itself that one of its commits is past the question: it
//! publishes ([`Graph::commits_since_open`]).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use engram_authz::{AUTHZ_NS, PolicySnapshot, Principal, PrincipalParts, SessionPolicy};
use engram_bolt::{AdminCaller, AdminContext, AdminExecutor, AuditShare, BoltServer, NoAudit, Pack, StatementRegistry};
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Stmt, Value, parse_any};
use engram_graph::going::What;
use engram_graph::{Graph, run_stmt};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_server::Served;
use engram_server::admin::{AdminOptions, Administration, Gone};
use engram_store::paged::BlockCache;
use engram_store::{AtRest, NamespaceRegistry, NamespaceRole, Store, StoredValue};

/// What the late commit writes, and what a neighbour holds.
const LATE: &str = "late-crate-5f1c9a7e04b2";
const BESIDE: &str = "beside-crate-c83d20f6e91b";

/// The label a late statement gives its first node, a name nobody had used.
const LATE_LABEL: &str = "LateCrate7d20c5be91a4";

/// When a database is dropped here, and the time between two purges.
const DROPPED: u64 = 2_000;
const HOUR: u64 = 60 * 60 * 1000;

/// How many commits the window remembers here.
const WINDOW: usize = 16;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What is done once, inside a commit of a graph that is past the question.
#[derive(Default)]
struct Within {
    graph: Mutex<Option<Arc<Graph>>>,
    act: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Within {
    /// Whether the graph publishes now.
    fn is_past_the_question(&self) -> bool {
        let graph = lock(&self.graph).clone();
        graph.is_some_and(|g| g.commits_since_open().is_none())
    }

    fn here(&self) {
        if self.is_past_the_question() {
            let act = lock(&self.act).take();
            if let Some(act) = act {
                act();
            }
        }
    }
}

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The files under `dir` in which `text` can be read.
fn files_with(dir: &Path, text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).expect("the directory").flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files_with(&path, text));
        } else if std::fs::read(&path).expect("read").windows(text.len()).any(|w| w == text.as_bytes()) {
            found.push(path.file_name().expect("a name").to_string_lossy().into_owned());
        }
    }
    found
}

/// Its administration over `store`: realm 7, whose home is namespace 1.
fn administered(store: &Store) -> (Arc<Administration>, Arc<Served>) {
    engram_bolt::server::serve_databases_for_test(true);
    let mut registry = NamespaceRegistry::new();
    registry.declare(AUTHZ_NS, NamespaceRole::System).expect("declare");
    let cap = registry.mint_system_write().expect("the one capability");
    registry.declare(Namespace(1), NamespaceRole::TenantOverlay(Realm(7))).expect("declare");
    let served = Arc::new(Served::new(registry));
    let rows = store.clone();
    let evict = move |gone: Gone| {
        if let Gone::Database(realm, number) = gone {
            let _ = engram_graph::database_info::complete_database_drop(&rows, None, realm, number);
        }
    };
    let options = AdminOptions { dual_control: false, ..AdminOptions::default() };
    let opened = Administration::open(store.clone(), Arc::clone(&served), cap, PolicySnapshot::new(), options, Box::new(evict));
    let admin = opened.unwrap_or_else(|e| panic!("open: {e}")).admin;
    served.databases().read(store, Some(&served.load())).expect("the list");
    (admin, served)
}

/// `src`, by the tenant's administrator.
fn administer(admin: &Administration, src: &str) -> Result<(), String> {
    administer_at(admin, src, DROPPED)
}

fn administer_at(admin: &Administration, src: &str, now_ms: u64) -> Result<(), String> {
    let Ok(Stmt::Admin(cmd)) = parse_any(src) else {
        panic!("{src}: no administrative statement");
    };
    let tad = Principal::new(PrincipalParts {
        subject: "tad".into(),
        issuer: "local".into(),
        realms: [Realm(7)].into_iter().collect(),
        roles: ["tenant_admin:7".to_string()].into_iter().collect(),
        authenticated_at_ms: 1_000,
        ..PrincipalParts::default()
    });
    let policy = SessionPolicy::compile(&tad, &admin.policy().load(), now_ms).expect("a policy");
    let mut tickets = Vec::new();
    let caller = AdminCaller {
        connection: 1,
        principal: &tad,
        policy: &policy,
        now_ms,
        tls: true,
        loopback: true,
        statement: [0; 32],
        realm: Realm(7),
        share: AuditShare::Realm(Realm(7)),
    };
    let mut cx = AdminContext::new(caller, &NoAudit, &mut tickets).at_home(Some((Realm(7), Namespace(1))));
    admin.execute(&mut cx, &cmd).map(drop).map_err(|e| format!("{src}: {}: {}", e.code, e.message))
}

fn stated(graph: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("{src}: {e:?}"));
    run_stmt(graph, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("{src}: {e}")).rows
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    /// Before a row of it is sealed.
    Unsealed,
    /// Its rows are sealed, and none is in the log.
    Sealed,
    /// Its rows can be seen, and it has not returned.
    Published,
}

/// More commits than the window remembers, of nobody's graph.
fn past_the_window(store: &Store) {
    let far = KeyPrefix { realm: Realm(9), namespace: Namespace(1), kind: Kind::KV, partition: Partition(0) };
    // Not each waited for on its own.
    store.set_group_commit(true);
    for i in 0..2 * WINDOW as u32 {
        store.put(&far, &i.to_be_bytes(), StoredValue::Plain(vec![1])).expect("put");
    }
    store.set_group_commit(false);
}

/// The purge that was asked, as the server's maintenance makes it of a paged store:
/// everything out of memory, the log cut behind it, every segment written anew, one as of
/// many, and what the log still has in memory. Such a log is never rewritten: what a
/// checkpoint leaves in its file is what came after the spill.
fn purge(store: &Store, dir: &Path, cache: &Arc<BlockCache>, what: &str) {
    let pass = store.history_purge_pass();
    store.seal();
    let (_, below) = store.spill_sealed_into_reporting(dir, cache).unwrap_or_else(|e| panic!("{what}: the spill: {e}"));
    if let Some(seq) = below {
        store.checkpoint_wal(seq).expect("a checkpoint");
    }
    store.compact_paged_purging(dir, cache, None).unwrap_or_else(|e| panic!("{what}: the compaction: {e}"));
    store.purge_log_window();
    let _ = store.history_purge_done(pass);
}

/// Has the commit of a transaction walk the store once more past the question, and
/// `within` run there: it is older than the window at each look before the question.
fn walks_past_the_question(store: &Store, within: &Arc<Within>) {
    store.set_commit_window_capacity(WINDOW);
    past_the_window(store);
    let (rows, within) = (store.clone(), Arc::clone(within));
    store.set_span_window_hook(Some(Arc::new(move || {
        if within.is_past_the_question() {
            within.here();
        } else if lock(&within.act).is_some() {
            past_the_window(&rows);
        }
    })));
}

fn a_drop_within_a_commit(encrypted: bool, at: At) {
    let what = format!("encrypted: {encrypted}, the drop {at:?}");
    let dir = Dir(std::env::temp_dir().join(format!("engram-late-commit-{encrypted}-{at:?}-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir_all(&dir.0).expect("a directory");
    let within = Arc::new(Within::default());
    let at_rest = encrypted.then(|| {
        let rng = Arc::new(SystemKeyRng::new());
        let custodian = Arc::new(LocalCustodian::new(vec![(1, [7u8; 32])], rng.clone()));
        let ring = Arc::new(KeyRing::new(custodian, Arc::new(MemoryKeyTable::new()), rng, KeyRingConfig::default()));
        ring.provision(Realm(7), 1_000).expect("the realm's key");
        let within = Arc::clone(&within);
        AtRest::new(ring, Arc::new(move || {
            within.here();
            1_000
        }))
    });
    let (store, cache) = Store::open_paged_dir_with_wal_with(&dir.0, 1 << 20, &dir.0.join("engram.wal"), at_rest)
        .unwrap_or_else(|e| panic!("{what}: the store: {e:?}"));
    let (admin, served) = administered(&store);
    for name in ["harbor", "quarry"] {
        administer(&admin, &format!("CREATE DATABASE {name}")).expect("made");
    }
    let number = |name: &str| served.databases().find(Realm(7), Namespace(1), name).expect("listed").number;
    let (harbor, quarry) = (number("harbor"), number("quarry"));
    let beside = Graph::new(store.clone(), Realm(7), quarry);
    stated(&beside, &format!("CREATE (:Crate {{mark: '{BESIDE}'}})"));
    let graph = Arc::new(Graph::new(store.clone(), Realm(7), harbor));
    graph.set_precision_locking(true);
    stated(&graph, "CREATE (:Crate {mark: 'one before'})");

    // The late commit: written, and not committed yet.
    let merge = parse_any(&format!("MERGE (c:Crate {{mark: '{LATE}'}})")).expect("parses");
    let (txn, wrote) = graph.with_txn(graph.open_txn(), || run_stmt(&graph, &merge, BTreeMap::new()));
    wrote.unwrap_or_else(|e| panic!("{what}: {e}"));

    let dropped: Arc<Mutex<Option<Result<(), String>>>> = Arc::default();
    *lock(&within.graph) = Some(Arc::clone(&graph));
    *lock(&within.act) = Some({
        let (admin, dropped) = (Arc::clone(&admin), Arc::clone(&dropped));
        Box::new(move || *lock(&dropped) = Some(administer(&admin, "DROP DATABASE harbor")))
    });
    match at {
        // Its next row is sealed by a sealer made anew, which asks the clock.
        At::Unsealed => store.at_rest().expect("encrypted").keys_changed_in(Realm(7)),
        At::Sealed => walks_past_the_question(&store, &within),
        At::Published => {
            let within = Arc::clone(&within);
            graph.set_commit_window_hook_for_test(Some(Arc::new(move |_: &Graph, _: u64| within.here())));
        }
    }
    let landed = graph.commit_owned(txn);
    store.set_span_window_hook(None);
    *lock(&within.graph) = None;

    let done = lock(&dropped).take().unwrap_or_else(|| panic!("the premise: no drop ran within the commit ({what})"));
    done.unwrap_or_else(|e| panic!("{what}: {e}"));
    if at == At::Unsealed {
        assert!(landed.is_err(), "a commit whose key was destroyed before its rows were sealed was taken ({what})");
    } else {
        landed.unwrap_or_else(|e| panic!("the premise: a commit past the question lands ({what}): {e}"));
    }

    // What the files hold now, before anything is purged.
    let found = files_with(&dir.0, LATE);
    if encrypted {
        assert_eq!(found, Vec::<String>::new(), "a value of a dropped database can be read in a file ({what})");
    } else {
        assert!(!found.is_empty(), "the control: on a store in the clear the log holds it until the purge ({what})");
        assert!(store.take_history_purge(), "the drop asked for no purge ({what})");
    }

    purge(&store, &dir.0, &cache, &what);
    assert_eq!(files_with(&dir.0, LATE), Vec::<String>::new(), "a file still holds what came after the drop, past the purge ({what})");
    assert!(!store.may_hold_namespace(Realm(7), harbor), "a row of the dropped database is held past the purge ({what})");

    // The neighbour's is there.
    let read = stated(&beside, "MATCH (c:Crate) RETURN c.mark");
    assert_eq!(read, [[Value::Str(BESIDE.into())]], "a drop took a neighbour's row ({what})");
    assert_eq!(files_with(&dir.0, BESIDE).is_empty(), encrypted, "the control: what can be read in a file is found there ({what})");
}

#[test]
fn a_drop_within_a_commit_on_an_encrypted_store_leaves_nothing_that_can_be_read() {
    for at in [At::Unsealed, At::Sealed, At::Published] {
        a_drop_within_a_commit(true, at);
    }
}

#[test]
fn a_drop_within_a_commit_in_the_clear_leaves_nothing_past_the_purge() {
    for at in [At::Sealed, At::Published] {
        a_drop_within_a_commit(false, at);
    }
}

/// A store in the clear with two databases, `harbor` and `jetty`, and nothing in either.
struct Clear {
    dir: Dir,
    store: Store,
    cache: Arc<BlockCache>,
    admin: Arc<Administration>,
    served: Arc<Served>,
    harbor: Namespace,
}

fn in_the_clear(name: &str) -> Clear {
    let dir = Dir(std::env::temp_dir().join(format!("engram-late-commit-{name}-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir_all(&dir.0).expect("a directory");
    let (store, cache) = Store::open_paged_dir_with_wal_with(&dir.0, 1 << 20, &dir.0.join("engram.wal"), None)
        .unwrap_or_else(|e| panic!("{name}: the store: {e:?}"));
    let (admin, served) = administered(&store);
    for database in ["harbor", "jetty"] {
        administer(&admin, &format!("CREATE DATABASE {database}")).expect("made");
    }
    let harbor = served.databases().find(Realm(7), Namespace(1), "harbor").expect("listed").number;
    Clear { dir, store, cache, admin, served, harbor }
}

/// Nothing is held as the database is dropped, and its first write lands while the clock
/// asks who stands on it, by a statement that ends with it.
#[test]
fn a_first_write_after_the_drop_waits_for_a_purge() {
    let Clear { dir, store, cache, admin, served, harbor } = in_the_clear("first");
    let graph = Graph::new(store.clone(), Realm(7), harbor);
    let ends: Arc<Mutex<bool>> = Arc::default();
    let refused: Arc<Mutex<Option<bool>>> = Arc::default();
    served.databases().set_standing(Box::new({
        let (ends, refused) = (Arc::clone(&ends), Arc::clone(&refused));
        move |what: What| {
            if what != What::Graph(Realm(7), harbor) {
                return 0;
            }
            if !*lock(&ends) {
                return 1;
            }
            let mut refused = lock(&refused);
            if refused.is_none() {
                let late = parse_any(&format!("CREATE (:{LATE_LABEL})")).expect("parses");
                *refused = Some(run_stmt(&graph, &late, BTreeMap::new()).is_err());
            }
            0
        }
    }));

    assert!(!store.may_hold_namespace(Realm(7), harbor), "the premise: nothing was written to it");
    administer(&admin, "DROP DATABASE harbor").expect("dropped");
    assert!(!store.take_history_purge(), "a drop of nothing asked for a purge");
    // Past the clock's first look, and past what the drop itself waits.
    for later in [1_000, 6_000] {
        assert!(!served.databases().purge_if_due(&store, DROPPED + later), "a purge was asked with nothing held");
    }

    *lock(&ends) = true;
    let asked = served.databases().purge_if_due(&store, DROPPED + 7_000);
    assert_eq!(*lock(&refused), Some(true), "the premise: the statement ran late, and its node was refused");
    assert!(store.may_hold_namespace(Realm(7), harbor), "the premise: its label landed");
    assert!(!files_with(&dir.0, LATE_LABEL).is_empty(), "the control: the log holds the label");
    assert!(asked && store.take_history_purge(), "what landed after the drop of an empty database waits for no purge");
    purge(&store, &dir.0, &cache, "the first write");
    assert_eq!(files_with(&dir.0, LATE_LABEL), Vec::<String>::new(), "a file still holds what landed after the drop");

    // And that was the last of it.
    assert!(!served.databases().purge_if_due(&store, DROPPED + 9 * HOUR), "a purge was asked with nothing held");
    administer_at(&admin, "DROP DATABASE jetty", DROPPED + 9 * HOUR).expect("dropped");
    assert!(!served.databases().unfinished().contains(&(Realm(7), harbor)), "a drop with nothing left is not finished");
}

/// The commit is held until the purge its drop asked for is done, the clock has looked
/// and another drop has had the finished ones say so; then it lands.
#[test]
fn a_commit_that_lands_after_the_drops_purge_waits_for_the_next() {
    let Clear { dir, store, cache, admin, served, harbor } = in_the_clear("held");
    let graph = Arc::new(Graph::new(store.clone(), Realm(7), harbor));
    graph.set_precision_locking(true);
    stated(&graph, "CREATE (:Crate {mark: 'one before'})");
    let standing = Arc::new(AtomicUsize::new(1));
    served.databases().set_standing(Box::new({
        let standing = Arc::clone(&standing);
        move |what: What| if what == What::Graph(Realm(7), harbor) { standing.load(Ordering::SeqCst) } else { 0 }
    }));

    let merge = parse_any(&format!("MERGE (c:Crate {{mark: '{LATE}'}})")).expect("parses");
    let (txn, wrote) = graph.with_txn(graph.open_txn(), || run_stmt(&graph, &merge, BTreeMap::new()));
    wrote.unwrap_or_else(|e| panic!("{e}"));
    let within = Arc::new(Within::default());
    *lock(&within.graph) = Some(Arc::clone(&graph));
    *lock(&within.act) = Some({
        let (store, cache, files) = (store.clone(), Arc::clone(&cache), dir.0.clone());
        let (admin, served) = (Arc::clone(&admin), Arc::clone(&served));
        Box::new(move || {
            administer(&admin, "DROP DATABASE harbor").expect("dropped");
            assert!(store.take_history_purge(), "the premise: the drop asked for a purge");
            purge(&store, &files, &cache, "within the commit");
            assert!(!store.may_hold_namespace(Realm(7), harbor), "the premise: that purge left nothing");
            for later in [1_000, 6_000, 2 * HOUR] {
                assert!(!served.databases().purge_if_due(&store, DROPPED + later), "a purge was asked with nothing held");
            }
            administer_at(&admin, "DROP DATABASE jetty", DROPPED + 2 * HOUR).expect("dropped");
            assert!(
                served.databases().unfinished().contains(&(Realm(7), harbor)),
                "a drop was finished while a commit stood on the database"
            );
        })
    });
    walks_past_the_question(&store, &within);
    let landed = graph.commit_owned(txn);
    store.set_span_window_hook(None);
    *lock(&within.graph) = None;
    assert!(lock(&within.act).is_none(), "the premise: the drop ran within the commit");
    landed.unwrap_or_else(|e| panic!("the premise: a commit past the question lands: {e}"));
    standing.store(0, Ordering::SeqCst);

    assert!(!files_with(&dir.0, LATE).is_empty(), "the control: the log holds the value");
    let asked = served.databases().purge_if_due(&store, DROPPED + 2 * HOUR + 1_000);
    assert!(asked && store.take_history_purge(), "a commit that landed after the drop's purge waits for no other");
    purge(&store, &dir.0, &cache, "after the commit");
    assert_eq!(files_with(&dir.0, LATE), Vec::<String>::new(), "a file still holds what landed after the drop");
}

/// Nothing was ever in it and nothing stands on it: no purge, whenever it is looked at.
#[test]
fn a_drop_of_an_empty_database_asks_for_no_purge() {
    let Clear { dir: _dir, store, admin, served, harbor, .. } = in_the_clear("empty");
    administer(&admin, "DROP DATABASE harbor").expect("dropped");
    for later in [0, 1_000, HOUR, 9 * HOUR] {
        assert!(!served.databases().purge_if_due(&store, DROPPED + later), "a drop of nothing had a purge asked");
    }
    administer_at(&admin, "DROP DATABASE jetty", DROPPED + 9 * HOUR).expect("dropped");
    assert!(!served.databases().unfinished().contains(&(Realm(7), harbor)), "a drop of nothing is not finished");
    assert!(!store.take_history_purge(), "a drop of nothing asked for a purge");
}

/// An administrative statement holds the list of databases while it runs, and asks nobody then
/// what stands on one: a session that still does is ended by the maintenance's look. The drops
/// here end nothing themselves, as if what stands had come after them.
#[test]
fn what_still_stands_is_ended_by_the_maintenance_and_no_statement_asks_for_it() {
    const CONNECTION: u64 = 7;
    let Clear { dir, store, cache, admin, served, harbor } = in_the_clear("look");
    administer(&admin, "CREATE DATABASE quarry").expect("made");
    let quarry = served.databases().find(Realm(7), Namespace(1), "quarry").expect("listed").number;
    stated(&Graph::new(store.clone(), Realm(7), quarry), "CREATE (:Crate)");
    let statements = Arc::new(StatementRegistry::new(0, Arc::new(|| 5_000)));
    let asked = Arc::new(AtomicUsize::new(0));
    served.databases().set_standing(Box::new({
        let (asked, statements) = (Arc::clone(&asked), Arc::clone(&statements));
        move |what: What| {
            asked.fetch_add(1, Ordering::SeqCst);
            statements.end_on(what)
        }
    }));

    // A session on harbor, its transaction open.
    let mut session = BoltServer::shared(Arc::new(Graph::new(store.clone(), Realm(7), harbor)));
    statements.open(CONNECTION);
    session.set_connection_id(CONNECTION);
    session.set_statements(Arc::clone(&statements));
    session.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
    let mut say = |tag: u8, fields: Vec<Value>| {
        let mut payload = Vec::new();
        let fields: Vec<Pack> = fields.into_iter().map(Pack::Value).collect();
        engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encodes");
        let size = u16::try_from(payload.len()).expect("a short message").to_be_bytes();
        let reply = session.feed(&[&size[..], &payload, &[0, 0]].concat()).expect("fed");
        // Its tag, behind the chunk's two bytes of length and the marker of the structure.
        (reply[3], String::from_utf8_lossy(&reply).into_owned())
    };
    let none = || Value::Map(BTreeMap::new());
    let write = vec![Value::Str("CREATE (:Crate)".into()), none(), none()];
    for (tag, fields) in [(0x01, vec![none()]), (0x6A, vec![none()]), (0x11, vec![none()]), (0x10, write)] {
        let (answer, said) = say(tag, fields);
        assert_eq!(answer, 0x70, "the premise: a transaction is open, and has written: {said}");
    }
    let holds = || store.gc_watermark() < store.now_ts();

    administer(&admin, "DROP DATABASE harbor").expect("dropped");
    // Its label was committed as the transaction made it, and a look waits for the purge that takes it.
    assert!(store.take_history_purge(), "the premise: the drop asked for a purge");
    purge(&store, &dir.0, &cache, "the label");
    assert!(!store.may_hold_namespace(Realm(7), harbor), "the premise: that purge left nothing");
    administer_at(&admin, "DROP DATABASE jetty", DROPPED + 2 * HOUR).expect("dropped");
    assert_eq!(asked.load(Ordering::SeqCst), 0, "an administrative statement asked who stands while it held the list");
    assert!(served.databases().unfinished().contains(&(Realm(7), harbor)), "a drop was finished that nobody had looked at");
    assert!(holds(), "the premise: the session's transaction still holds its point");

    served.databases().purge_if_due(&store, DROPPED + 2 * HOUR + 1_000);
    assert!(asked.swap(0, Ordering::SeqCst) > 0, "the maintenance's look asked nobody");
    assert!(!holds(), "a session's transaction on a dropped database outlived the maintenance's look");
    let (tag, said) = say(0x12, Vec::new());
    assert!(tag == 0x7F && said.contains("Transaction.Terminated"), "it was committed, or refused otherwise: {said}");

    // The next drop finds what the look found, and asks nobody either, though its rows are held.
    administer_at(&admin, "DROP DATABASE quarry", DROPPED + 4 * HOUR).expect("dropped");
    assert_eq!(asked.load(Ordering::SeqCst), 0, "an administrative statement asked who stands while it held the list");
    assert!(!served.databases().unfinished().contains(&(Realm(7), harbor)), "a drop with nothing left is not finished");
}
