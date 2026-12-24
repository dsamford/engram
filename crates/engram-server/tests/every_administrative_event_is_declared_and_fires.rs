//! Every `sometimes!` event administration fires is declared by its
//! subsystem, `AdminSeam`, and every one it declares fires (remediation plan
//! V10, gate G10). Administration is outside the simulation's sweep —
//! `engram-sim` builds no server — so this test is its coverage floor, and it
//! fails in both directions: an `admin.` event the source fires that the
//! subsystem does not declare, and a declared event that never fired.
//!
//! Each event is driven through the executor on this thread, inside one
//! trace, by what it says happened: a refusal by the statement it refuses, a
//! boot's by the catalogue the boot meets, a column's by the statement that
//! changes it. Each step asserts its outcome too, so an event fired for the
//! wrong reason fails here as well. The subsystem's crash point is reached:
//! a reseal stopped there leaves its old generations out of the key and
//! live, a change to the key meanwhile is refused, and the next start
//! destroys them.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use engram_audit::AuditEvent;
use engram_authz::{
    AUTHZ_NS, Action, CatalogueRow, ColumnPhase, Effect, EncryptedColumn, Grant, PolicySnapshot, Principal,
    PrincipalParts, Resource, SessionPolicy,
};
use engram_bolt::{
    AdminCaller, AdminContext, AdminExecutor, AdminRefusal, AuditRefused, AuditShare, AuditSink, AuditTicket,
    GraphResolver, NoAudit, ResolveError,
};
use engram_crypto::{
    Custodian, KeyEpoch, KeyError, KeyId, KeyMaterial, KeyRing, KeyRingConfig, KeyRow, KeyTable, LocalCustodian,
    MemoryKeyTable, ShredRecord, SystemKeyRng, WrappedKey,
};
use engram_cypher::{AdminCmd, Stmt, Value};
use engram_graph::{Graph, QueryResult};
use engram_key::{Namespace, Partition, Realm};
use engram_observe::{Subsystem, with_crash_at, with_trace};
use engram_server::Served;
use engram_server::admin::{AdminOptions, AdminSeam, Administration, Loaded, catalog_for};
use engram_store::{NamespaceRegistry, NamespaceRole, Store, StoredValue, SystemWrite, SystemWriteCap, system_commit};

/// The crash point the subsystem declares.
const RESEAL_STOPPED: &str = "admin.between_retiring_a_reseals_old_generations_and_destroying_them";

/// The graph every column statement here names.
const GRAPH: (Realm, Namespace) = (Realm(7), Namespace(1));

#[test]
fn every_administrative_event_is_declared_and_fires() {
    let registration = AdminSeam::register();
    let declared: BTreeSet<&str> = registration.sometimes_events().iter().map(|e| e.0).collect();

    // Every event the source fires is declared, and nothing is declared
    // that the source no longer fires.
    let in_source = fired_in_source();
    let undeclared: Vec<&String> = in_source.iter().filter(|e| !declared.contains(e.as_str())).collect();
    assert!(
        undeclared.is_empty(),
        "administration fires `sometimes!` events its subsystem does not declare, which no coverage floor sees: {undeclared:?}"
    );
    let stale: Vec<&&str> = declared.iter().filter(|d| !in_source.contains(**d)).collect();
    assert!(stale.is_empty(), "the subsystem declares events no administration source fires: {stale:?}");

    // Every declared event fires.
    let ((), trace) = with_trace(|| {
        boots();
        statements();
        holds_and_erasures();
        columns();
        a_reseal_stopped_before_its_old_generations_were_destroyed();
        a_dropped_namespaces_generation_its_drop_left_live();
        a_namespace_dropped_beneath_its_column_keys();
        a_shredded_property_with_values_in_the_clear();
    });
    let coverage = engram_observe::coverage(registration.sometimes_events(), [&trace]);
    assert!(
        coverage.never_fired.is_empty(),
        "declared administrative events that never fired: {:?}. A state never reached is a claim never tested.",
        coverage.never_fired
    );
    let unseen: Vec<&String> = coverage.undeclared.iter().filter(|e| e.starts_with("admin.")).collect();
    assert!(unseen.is_empty(), "administrative events fired and declared nowhere: {unseen:?}");
    let broken: Vec<&str> = trace.violations().iter().map(|e| e.name.as_str()).collect();
    assert!(broken.is_empty(), "invariants broken while administering: {broken:?}");
}

/// Every `sometimes!("admin.…")` literal in this crate's source.
fn fired_in_source() -> BTreeSet<String> {
    let mut files = Vec::new();
    let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("the source directory").flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|x| x == "rs") {
                files.push(path);
            }
        }
    }
    let mut out = BTreeSet::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("a source file");
        for (at, needle) in text.match_indices("sometimes!(") {
            let rest = text[at + needle.len()..].trim_start();
            if let Some(name) = rest.strip_prefix('"').and_then(|r| r.split('"').next()) {
                if name.starts_with("admin.") {
                    out.insert(name.to_string());
                }
            }
        }
    }
    assert!(!out.is_empty(), "the scan found no administrative event: it has stopped matching");
    out
}

// ─── The executor, as a boot builds it ──────────────────────────────────────

/// An in-memory store that seals at rest, as an opted-in directory does.
fn sealed_store() -> Store {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [7u8; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    Store::with_at_rest(engram_store::AtRest::new(ring, Arc::new(|| 1_000)))
}

fn ring(store: &Store) -> &Arc<KeyRing> {
    store.at_rest().expect("a sealed store").ring()
}

/// A fresh registry serving the catalogue, and its one capability: a boot's.
fn catalogue() -> (Arc<Served>, SystemWriteCap) {
    let mut reg = NamespaceRegistry::new();
    reg.declare(AUTHZ_NS, NamespaceRole::System).expect("declare");
    let cap = reg.mint_system_write().expect("the one capability");
    (Arc::new(Served::new(reg)), cap)
}

/// The catalogue over `store`, opened as a boot opens it: dual control on,
/// a minute's request window, and the customer-held key `acme` declared for
/// realm 8.
fn open(store: &Store) -> Result<Loaded, String> {
    let (reg, cap) = catalogue();
    Administration::open(
        store.clone(),
        reg,
        cap,
        PolicySnapshot::new(),
        AdminOptions {
            request_window_ms: 60_000,
            tenant_keys: [("acme".to_string(), Realm(8))].into_iter().collect(),
            ..AdminOptions::default()
        },
        Box::new(|_| {}),
    )
}

/// `rows`, each written under the key given — none of them the key a
/// statement computes — as an earlier release or the files left them.
fn plant(store: &Store, rows: &[(&CatalogueRow, &[u8])]) {
    let (reg, cap) = catalogue();
    let writes = rows
        .iter()
        .map(|(row, body)| SystemWrite::Put {
            kind: row.kind(),
            partition: Partition(0),
            body: body.to_vec(),
            value: StoredValue::Plain(row.encode()),
        })
        .collect();
    system_commit(store, &reg.load(), &cap, AUTHZ_NS, writes).expect("planted");
}

/// The executor over `store`, serving graph 7/1, which holds `n` nodes
/// `(:P {name, salary, dept})` written in the clear — `dept` one of three
/// values — and that graph.
fn serving(store: &Store, n: i64) -> (Arc<Administration>, Arc<Graph>) {
    let admin = open(store).expect("open").admin;
    let graph = Arc::new(Graph::new(store.clone(), GRAPH.0, GRAPH.1));
    for i in 0..n {
        let props = [
            ("name".to_string(), Value::Str(format!("p{i}"))),
            ("salary".to_string(), Value::Str(format!("salarymarker-{i}"))),
            ("dept".to_string(), Value::Str(format!("dept-{}", i % 3))),
        ]
        .into_iter()
        .collect();
        graph.create_node(&["P".to_string()], &props).expect("a node");
    }
    let served = Arc::clone(&graph);
    let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, ns: Namespace| {
        if (r, ns) == GRAPH {
            Ok(Arc::clone(&served))
        } else {
            Err(ResolveError::NotServed)
        }
    });
    admin.set_graphs(resolver);
    (admin, graph)
}

/// The next start over `store`: the catalogue read again, graph 7/1 built
/// afresh with the columns the catalogue records, and what the boot
/// finishes, in the order the server's boot runs it — said.
fn restarted(store: &Store) -> (Arc<Administration>, Arc<Graph>, Vec<String>) {
    let (admin, graph) = serving(store, 0);
    graph
        .set_columns(catalog_for(&admin.policy().load(), GRAPH.0, GRAPH.1))
        .expect("columns");
    let mut said = admin.resume_shreds(3_000, &|_, _| Ok(()));
    said.extend(admin.resume_backfills());
    said.extend(admin.resume_reseals(3_000, &|_, _| Ok(())));
    (admin, graph, said)
}

// ─── Who administers ────────────────────────────────────────────────────────

/// A local principal of `realms` holding `roles`.
fn principal_of(subject: &str, realms: &[u32], roles: &[&str]) -> Principal {
    Principal::new(PrincipalParts {
        subject: subject.into(),
        issuer: "local".into(),
        realms: realms.iter().map(|r| Realm(*r)).collect(),
        roles: roles.iter().map(|r| r.to_string()).collect(),
        authenticated_at_ms: 1_000,
        ..PrincipalParts::default()
    })
}

/// Realm 7's own administrator.
fn tad() -> Principal {
    principal_of("tad", &[7], &["tenant_admin:7"])
}

fn key_admin(subject: &str) -> Principal {
    principal_of(subject, &[], &["key_admin"])
}

fn security_admin(subject: &str) -> Principal {
    principal_of(subject, &[], &["security_admin"])
}

/// `cmd`, run by `p` against `admin`, recorded through `audit`.
fn audited_as(admin: &Administration, p: &Principal, cmd: &AdminCmd, audit: &dyn AuditSink) -> Result<QueryResult, AdminRefusal> {
    let policy = SessionPolicy::compile(p, &admin.policy().load(), 2_000).expect("a policy");
    let mut tickets = Vec::new();
    let caller = AdminCaller {
        connection: 1,
        principal: p,
        policy: &policy,
        now_ms: 2_000,
        tls: false,
        loopback: true,
        statement: [0; 32],
        realm: engram_authz::SYSTEM_REALM,
        share: AuditShare::Realm(engram_authz::SYSTEM_REALM),
    };
    let mut cx = AdminContext::new(caller, audit, &mut tickets);
    admin.execute(&mut cx, cmd)
}

/// `src`, an administrative statement, as the parser reads it.
fn statement(src: &str) -> AdminCmd {
    match engram_cypher::parse_any(src) {
        Ok(Stmt::Admin(cmd)) => cmd,
        other => panic!("{src}: {other:?}"),
    }
}

/// `src` run by `p`, with nothing audited: what it answered.
fn run(admin: &Administration, p: &Principal, src: &str) -> Result<QueryResult, AdminRefusal> {
    audited_as(admin, p, &statement(src), &NoAudit)
}

/// `src` run by `p`, which must succeed.
fn by(admin: &Administration, p: &Principal, src: &str) -> QueryResult {
    run(admin, p, src).unwrap_or_else(|r| panic!("{src}: {}", r.message))
}

/// `src` run by `p`, which must be refused: the refusal.
fn refused(admin: &Administration, p: &Principal, src: &str) -> AdminRefusal {
    match run(admin, p, src) {
        Ok(r) => panic!("{src} was not refused: {:?}", r.rows),
        Err(e) => e,
    }
}

/// The id of the request `asked` returned.
fn pending_id(asked: &QueryResult) -> String {
    match asked.rows.first().map(|r| (&r[0], &r[1])) {
        Some((Value::Str(id), Value::Str(status))) if status == "pending" => id.clone(),
        _ => panic!("not a pending request: {:?}", asked.rows),
    }
}

/// Request `id`, approved by `p`.
fn approved(admin: &Administration, p: &Principal, id: &str) -> Result<QueryResult, AdminRefusal> {
    audited_as(admin, p, &AdminCmd::ApproveRequest { id: id.into() }, &NoAudit)
}

/// Graph 7/1's `property`, as the catalogue records it.
fn column(admin: &Administration, property: &str) -> Option<EncryptedColumn> {
    admin
        .policy()
        .load()
        .columns_of(GRAPH.0, GRAPH.1)
        .and_then(|g| g.props.get(property).cloned())
}

/// The generations graph 7/1's catalogue records for column key `hr`.
fn hr_generations(admin: &Administration) -> Vec<u32> {
    admin
        .policy()
        .load()
        .columns_of(GRAPH.0, GRAPH.1)
        .and_then(|g| g.keys.get("hr").cloned())
        .unwrap_or_default()
}

/// Whether the key ring holds realm 7's generation `g` destroyed.
fn destroyed(store: &Store, g: u32) -> bool {
    ring(store).is_destroyed(KeyId::column(GRAPH.0, GRAPH.1, KeyEpoch(g))).expect("the key table")
}

/// A sink that runs `then` at the first record a change waits for — when a
/// statement has made its checks and not yet its change — as if another
/// administrator's statement, or a writer's, landed there.
struct Between<F: Fn() + Send + Sync> {
    then: F,
    ran: AtomicBool,
}

impl<F: Fn() + Send + Sync> Between<F> {
    fn new(then: F) -> Self {
        Between {
            then,
            ran: AtomicBool::new(false),
        }
    }
}

impl<F: Fn() + Send + Sync> AuditSink for Between<F> {
    fn record(&self, _: u64, _: Realm, _: Option<&Principal>, _: AuditEvent) -> Result<Option<AuditTicket>, AuditRefused> {
        Ok(None)
    }

    fn record_durable(&self, _: u64, _: Realm, _: Option<&Principal>, _: AuditEvent) -> Result<(), AuditRefused> {
        if !self.ran.swap(true, Ordering::SeqCst) {
            (self.then)();
        }
        Ok(())
    }
}

/// A customer-held key, as the key ring knows it by the name
/// `[[keys.tenant]]` gives it: a keystore of its own.
struct Customer(String, LocalCustodian);

impl Custodian for Customer {
    fn name(&self) -> &str {
        &self.0
    }
    fn root_epoch(&self) -> u32 {
        self.1.root_epoch()
    }
    fn wrap(&self, id: KeyId, m: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        let mut w = self.1.wrap(id, m)?;
        w.custodian = self.0.clone();
        Ok(w)
    }
    fn unwrap(&self, id: KeyId, w: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        self.1.unwrap(id, w)
    }
}

// ─── The events ─────────────────────────────────────────────────────────────

/// What a boot meets in the catalogue: rows under keys no statement
/// computes, which it settles under the ones that do; a binding written
/// before role names were scoped to realms, which it rewrites naming the
/// realm; and two rows of one fact, which refuse it, by name.
fn boots() {
    let store = Store::new();
    let staff = CatalogueRow::Role {
        name: "staff".into(),
        realm: Some(GRAPH.0),
    };
    let legacy = CatalogueRow::LegacyBinding {
        issuer: "local".into(),
        subject: "alice".into(),
        role: "staff".into(),
    };
    plant(&store, &[(&staff, &[0xA1; 16]), (&legacy, &[0xA2; 16])]);
    let loaded = open(&store).expect("the boot");
    assert!(loaded.notices.iter().any(|n| n.contains("name their role's realm")), "{:?}", loaded.notices);
    assert!(
        loaded.admin.policy().load().is_bound_in("local", "alice", &(Some(GRAPH.0), "staff".to_string())),
        "the binding was not applied under its role's realm"
    );

    let store = Store::new();
    let twice = |by: &str| {
        CatalogueRow::Grant(
            Grant::new("twice", Effect::Allow, Action::Read, Resource::Realm(GRAPH.0))
                .expect("a grant")
                .granted_by(by),
        )
    };
    plant(&store, &[(&twice("local/one"), &[0xB1; 16]), (&twice("local/another"), &[0xB2; 16])]);
    match open(&store) {
        Ok(_) => panic!("a boot served a policy with two rows of role \"twice\""),
        Err(e) => assert!(e.contains("role \"twice\""), "the refusal names the fact: {e}"),
    }
}

/// The statements that change the policy and the realms' keys, and the
/// refusals each meets.
fn statements() {
    let store = sealed_store();
    let keys = Arc::clone(ring(&store));
    keys.register(Arc::new(Customer(
        engram_server::bao::tenant_custodian("acme"),
        LocalCustodian::new(vec![(1, [3; 32])], Arc::new(SystemKeyRng::new())),
    )));
    keys.provision(Realm(9), 1_000).expect("realm 9's key");
    let admin = open(&store).expect("open").admin;
    let (sam, sue) = (security_admin("sam"), security_admin("sue"));
    let (kate, omar) = (key_admin("kate"), key_admin("omar"));

    // A session holding no right is refused for want of it.
    let r = refused(&admin, &principal_of("nobody", &[7], &[]), "SHOW REQUESTS");
    assert_eq!(r.code, "Neo.ClientError.Security.Forbidden", "{}", r.message);
    // A column encrypted for one label is refused by name.
    let r = refused(&admin, &tad(), "ALTER LABEL P ON GRAPH 7/1 ENCRYPT salary");
    assert!(r.message.contains("is refused") && r.message.contains("ALTER PROPERTY salary"), "{}", r.message);
    // A tenant's administrator gives itself no role, and makes no grant
    // that nothing enforces.
    by(&admin, &tad(), "CREATE ROLE staff FOR REALM 7");
    let r = refused(&admin, &tad(), "GRANT ROLE staff FOR REALM 7 TO USER 'tad'");
    assert!(r.message.contains("does not grant a role to itself"), "{}", r.message);
    let r = refused(&admin, &tad(), "GRANT TRAVERSE ON GRAPH 7/1 TO staff");
    assert!(r.message.contains("TRAVERSE") && r.message.contains("is refused"), "{}", r.message);
    assert!(admin.policy().load().grants().is_empty(), "a grant nothing enforces was stored");
    // A server administrator declares a namespace.
    by(&admin, &principal_of("srv", &[], &["server_admin"]), "CREATE NAMESPACE 6 AS OVERLAY FOR REALM 7");
    // A security administrator revokes a subject's sessions, and binds an
    // organisation — which waits for a second one, not for itself.
    by(&admin, &sam, "REVOKE SESSIONS FOR USER 'alice'");
    // A binding names the issuer whose tokens carry the organisation.
    let id = pending_id(&by(&admin, &sam, "BIND ORG 'acme' ISSUER 'https://idp.test' TO REALM 7"));
    let r = approved(&admin, &sam, &id).expect_err("a requester approved its own BIND ORG");
    assert_eq!(r.code, "Neo.ClientError.Security.Forbidden", "{}", r.message);
    assert_eq!(admin.policy().load().org_realm("https://idp.test", "acme"), None, "the requester's own approval bound the organisation");
    approved(&admin, &sue, &id).unwrap_or_else(|r| panic!("the second approval: {}", r.message));
    assert_eq!(admin.policy().load().org_realm("https://idp.test", "acme"), Some(GRAPH.0));
    // A customer-held key declared for another realm holds no other realm's
    // keys; declared for the realm, it takes them.
    let r = refused(&admin, &kate, "BIND REALM 9 KEYS TO 'acme'");
    assert!(r.message.contains("declared for realm 8"), "{}", r.message);
    by(&admin, &kate, "BIND REALM 8 KEYS TO 'acme'");
    assert_eq!(keys.custodian_name(Realm(8)), "bao:acme");
    // The tenant shred waits for a second key administrator, not for the one
    // that asked.
    let srv = principal_of("srv", &[], &["server_admin"]);
    by(&admin, &srv, "CREATE NAMESPACE 8 AS OVERLAY FOR REALM 9");
    let id = pending_id(&by(&admin, &kate, "DESTROY KEYS FOR REALM 9"));
    assert!(!admin.policy().load().is_shredded(Realm(9)), "a shred ran before its approval");
    let r = approved(&admin, &kate, &id).expect_err("a key administrator approved its own DESTROY KEYS");
    assert_eq!(r.code, "Neo.ClientError.Security.Forbidden", "{}", r.message);
    assert!(!admin.policy().load().is_shredded(Realm(9)), "the requester's own approval shredded realm 9");
    approved(&admin, &omar, &id).unwrap_or_else(|r| panic!("the shred: {}", r.message));
    assert!(admin.policy().load().is_shredded(Realm(9)), "the approved shred left realm 9 live");
    // A shredded realm takes no namespace again; and its drop, on a second
    // key administrator's word, deletes the declaration its shred left.
    let r = refused(&admin, &srv, "CREATE NAMESPACE 10 AS OVERLAY FOR REALM 9");
    assert!(r.message.contains("realm 9 is shredded"), "{}", r.message);
    let id = pending_id(&by(&admin, &kate, "DROP REALM 9"));
    approved(&admin, &omar, &id).unwrap_or_else(|r| panic!("the realm's drop: {}", r.message));
    let r = refused(&admin, &kate, "DROP REALM 9");
    assert!(r.message.contains("nothing of it is left to drop"), "the drop left realm 9's declaration: {}", r.message);
}

/// The audit trail's legal holds and erasures (remediation plan M35), each
/// handed to a trail of its own, as a boot hands the executor the server's:
/// a hold placed on one administrator's word and released on a second's, an
/// administrator refused the erasure of itself, an erasure run on a second
/// administrator's approval, and one refused while a hold keeps records that
/// name its subject.
fn holds_and_erasures() {
    let dir = std::env::temp_dir().join(format!("engram-admin-events-trail-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for d in ["conf", "audit", "beacons"] {
        std::fs::create_dir_all(dir.join(d)).expect("dir");
    }
    let lit = |rel: &str| format!("'{}'", dir.join(rel).display());
    let sec = engram_server::config::SecurityConfig::parse(&format!(
        "[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\ndir = {}\nbeacons = {}\n",
        lit("conf/keystore"),
        lit("conf/unlock"),
        lit("audit"),
        lit("beacons/beacons"),
    ))
    .expect("the test configuration parses");
    let place = sec.audit_place().expect("the trail has a place");
    let keys = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the keystore");
    let boot = engram_server::audit::BootReport {
        source: "test".into(),
        digest: sec.digest(),
        weakened: Vec::new(),
    };
    let trail = engram_server::audit::start(&sec.audit, &place, keys, boot).expect("the trail");
    let store = sealed_store();
    let admin = open(&store).expect("open").admin;
    admin.set_trail(trail.clone());
    let (sam, sue) = (security_admin("sam"), security_admin("sue"));

    let held = by(&admin, &sam, "SET LEGAL HOLD ON REALM 7");
    assert_eq!(held.rows, vec![vec![Value::Int(7), Value::Str("held".into())]]);
    let id = pending_id(&by(&admin, &sam, "RELEASE LEGAL HOLD ON REALM 7"));
    let released = approved(&admin, &sue, &id).unwrap_or_else(|r| panic!("the release: {}", r.message));
    assert_eq!(released.rows[0][1], Value::Str("executed".into()), "{:?}", released.rows);

    let r = refused(&admin, &sam, "ERASE SUBJECT 'sam' ISSUER 'local'");
    assert!(r.message.contains("does not erase itself"), "{}", r.message);
    let id = pending_id(&by(&admin, &sam, "ERASE SUBJECT 'alice' ISSUER 'local'"));
    let erased = approved(&admin, &sue, &id).unwrap_or_else(|r| panic!("the erasure: {}", r.message));
    assert_eq!(erased.rows[0][1], Value::Str("executed".into()), "{:?}", erased.rows);

    by(&admin, &sam, "SET LEGAL HOLD ON REALM 7");
    trail
        .durable(Realm(7), Some((Realm(7), "local", "carol")), Some(1), AuditEvent::tls_refused(), std::time::Duration::from_secs(10))
        .expect("carol is on realm 7's record");
    let r = refused(&admin, &sam, "ERASE SUBJECT 'carol' ISSUER 'local'");
    assert!(r.message.contains("legal hold on realm 7"), "{}", r.message);
    assert!(trail.stop(std::time::Duration::from_secs(10)), "the trail stopped with a beacon");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Column keys and encrypted properties on graph 7/1, and what lands
/// between a statement's checks and its change.
fn columns() {
    const N: i64 = 120;
    let store = sealed_store();
    let (admin, graph) = serving(&store, N);
    let (kate, omar) = (key_admin("kate"), key_admin("omar"));
    by(&admin, &tad(), "CREATE COLUMN KEY hr ON GRAPH 7/1");
    // A backfill that finds nothing left in the clear records the column
    // ACTIVE.
    by(&admin, &tad(), "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr");
    assert_eq!(column(&admin, "salary").map(|c| c.state), Some(ColumnPhase::Active));
    // A SEARCHABLE column of three values over 120 rows is warned about.
    let r = by(&admin, &tad(), "ALTER PROPERTY dept ON GRAPH 7/1 ENCRYPT WITH KEY hr MODE SEARCHABLE");
    assert!(
        matches!(r.rows.first().and_then(|row| row.get(5)), Some(Value::Str(w)) if w.contains("SEARCHABLE reveals")),
        "no warning: {:?}",
        r.rows
    );

    // An index declared between ENCRYPT's look and its change refuses it.
    let declared = Mutex::new(None);
    let between = Between::new(|| {
        let stmt = engram_cypher::parse_any("CREATE INDEX p_name FOR (n:P) ON (n.name)").expect("parses");
        *declared.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(engram_graph::run_stmt(&graph, &stmt, BTreeMap::new()).map(|_| ()).map_err(|e| e.to_string()));
    });
    let r = audited_as(&admin, &tad(), &statement("ALTER PROPERTY name ON GRAPH 7/1 ENCRYPT WITH KEY hr"), &between)
        .expect_err("an ENCRYPT over a property an index now holds");
    declared
        .into_inner()
        .unwrap_or_else(|e| e.into_inner())
        .expect("the index landed between the ENCRYPT's look and its change")
        .unwrap_or_else(|e| panic!("the index: {e}"));
    assert!(r.message.contains("indexed or constrained"), "{}", r.message);
    assert_eq!(column(&admin, "name"), None, "the property was recorded encrypted");

    // A drop of the key approved between an ENCRYPT's checks and its
    // commit refuses the ENCRYPT; the drop destroys the key.
    by(&admin, &tad(), "CREATE COLUMN KEY doomed ON GRAPH 7/1");
    let id = pending_id(&by(&admin, &kate, "DROP COLUMN KEY doomed ON GRAPH 7/1 CASCADE"));
    let dropped = Mutex::new(None);
    let between = Between::new(|| {
        *dropped.lock().unwrap_or_else(|e| e.into_inner()) = Some(approved(&admin, &omar, &id).map(|_| ()).map_err(|r| r.message));
    });
    let r = audited_as(&admin, &tad(), &statement("ALTER PROPERTY nickname ON GRAPH 7/1 ENCRYPT WITH KEY doomed"), &between)
        .expect_err("an ENCRYPT committed under a column key dropped after its checks");
    dropped
        .into_inner()
        .unwrap_or_else(|e| e.into_inner())
        .expect("the drop landed between the ENCRYPT's checks and its commit")
        .unwrap_or_else(|e| panic!("the drop: {e}"));
    assert!(r.message.contains("column key doomed") && r.message.contains("dropped"), "{}", r.message);
    assert_eq!(column(&admin, "nickname"), None, "the property was recorded under a dropped key");

    // A key a drop destroyed and did not record rotates no more.
    let made = by(&admin, &tad(), "CREATE COLUMN KEY lost ON GRAPH 7/1");
    let Some(Value::Int(g)) = made.rows.first().and_then(|row| row.get(1)).cloned() else {
        panic!("a generation: {:?}", made.rows);
    };
    let g = u32::try_from(g).expect("a generation");
    ring(&store).destroy(KeyId::column(GRAPH.0, GRAPH.1, KeyEpoch(g)), 1_500).expect("the drop destroyed the key");
    let r = refused(&admin, &tad(), "ROTATE COLUMN KEY lost ON GRAPH 7/1");
    assert!(r.message.contains("column key lost") && r.message.contains("destroyed"), "{}", r.message);

    // A column's reads put on the record by its tenant, and taken off it on
    // a second security administrator's word.
    by(&admin, &tad(), "ALTER PROPERTY salary ON GRAPH 7/1 AUDIT READS");
    assert_eq!(column(&admin, "salary").map(|c| c.audit_reads), Some(true));
    let id = pending_id(&by(&admin, &security_admin("sam"), "ALTER PROPERTY salary ON GRAPH 7/1 NO AUDIT READS"));
    assert_eq!(column(&admin, "salary").map(|c| c.audit_reads), Some(true), "reads went off the record unapproved");
    approved(&admin, &security_admin("sue"), &id).unwrap_or_else(|r| panic!("NO AUDIT READS: {}", r.message));
    assert_eq!(column(&admin, "salary").map(|c| c.audit_reads), Some(false));

    // DECRYPT FORCE, on a key administrator's word, returns every value.
    let id = pending_id(&by(&admin, &tad(), "ALTER PROPERTY dept ON GRAPH 7/1 DECRYPT FORCE"));
    approved(&admin, &omar, &id).unwrap_or_else(|r| panic!("DECRYPT FORCE: {}", r.message));
    assert_eq!(column(&admin, "dept"), None, "the property is still encrypted");
    assert_eq!(graph.plaintext_count("dept").expect("counted"), N as u64, "a value was left sealed");
}

/// Graph 7/1's `salary` encrypted under column key `hr`, and the key's
/// reseal approved and stopped at the subsystem's crash point: its values
/// are under the new generation, the old one is out of the key, and it is
/// live. The executor that stopped, and the old generation.
fn resealed_to_the_stop(store: &Store) -> (Arc<Administration>, u32) {
    let (admin, _graph) = serving(store, 30);
    by(&admin, &tad(), "CREATE COLUMN KEY hr ON GRAPH 7/1");
    by(&admin, &tad(), "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr");
    let old = hr_generations(&admin)[0];
    let id = pending_id(&by(&admin, &tad(), "ROTATE COLUMN KEY hr ON GRAPH 7/1 RESEAL"));
    let stopped = with_crash_at(RESEAL_STOPPED, || approved(&admin, &key_admin("omar"), &id));
    assert!(
        stopped.is_err(),
        "the reseal never reached the point between retiring its old generations and destroying them: {:?}",
        stopped.map(|r| r.map(|q| q.rows).map_err(|e| e.message))
    );
    let now = hr_generations(&admin);
    assert!(now.len() == 1 && now[0] != old, "the old generation is still in the key: {now:?}");
    assert!(!destroyed(store, old), "the old generation was destroyed before the stop");
    (admin, old)
}

/// A reseal stopped before it destroyed its old generations: a change to
/// its key meanwhile is refused by name, and the next start destroys them.
fn a_reseal_stopped_before_its_old_generations_were_destroyed() {
    let store = sealed_store();
    let (admin, old) = resealed_to_the_stop(&store);
    let r = refused(&admin, &tad(), "ROTATE COLUMN KEY hr ON GRAPH 7/1");
    assert!(r.message.contains("is being resealed"), "{}", r.message);
    drop(admin);
    let (admin, _graph, said) = restarted(&store);
    assert!(said.iter().any(|s| s.contains("finished the reseal of column key hr")), "{said:?}");
    assert!(destroyed(&store, old), "the next start left the old generation live: {said:?}");
    assert_eq!(column(&admin, "salary").map(|c| c.state), Some(ColumnPhase::Active));
}

/// A namespace whose drop — as a build before the R3 review of NEW-3
/// recorded one — named its key's generation and not a stopped reseal's old
/// one, which the next start destroys.
fn a_dropped_namespaces_generation_its_drop_left_live() {
    let store = sealed_store();
    let (admin, old) = resealed_to_the_stop(&store);
    let new = hr_generations(&admin)[0];
    drop(admin);
    store
        .at_rest()
        .expect("sealed")
        .drop_namespace(GRAPH.0, GRAPH.1, &[KeyId::column(GRAPH.0, GRAPH.1, KeyEpoch(new))])
        .expect("the drop as an earlier build recorded it");
    assert!(!destroyed(&store, old), "the control: the drop left the old generation live");
    let (admin, _graph) = serving(&store, 0);
    let said = admin.resume_shreds(3_000, &|_, _| Ok(()));
    assert!(destroyed(&store, old), "the start left a dropped namespace's column key generation live: {said:?}");
    assert!(said.iter().any(|s| s.contains("graph 7/1") && s.contains("1 generation")), "{said:?}");
}

/// A key table in memory that runs `then`, once, when a destruction is first
/// about to be recorded — as if another administrator's statement landed
/// after a `DROP NAMESPACE` read its graph's catalogue and before the drop
/// was recorded — and records no destruction while `unrecorded` is set.
struct BeforeTheRecord {
    inner: MemoryKeyTable,
    then: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    unrecorded: AtomicBool,
}

impl KeyTable for BeforeTheRecord {
    fn get(&self, id: KeyId) -> Result<Option<KeyRow>, KeyError> {
        self.inner.get(id)
    }
    fn put(&self, id: KeyId, row: KeyRow) -> Result<(), KeyError> {
        self.inner.put(id, row)
    }
    fn put_new(&self, id: KeyId, row: KeyRow) -> Result<bool, KeyError> {
        self.inner.put_new(id, row)
    }
    fn begin_shred(&self, realm: Realm, record: ShredRecord) -> Result<(), KeyError> {
        self.inner.begin_shred(realm, record)
    }
    fn finish_shred(&self, realm: Realm) -> Result<(), KeyError> {
        self.inner.finish_shred(realm)
    }
    fn shreds(&self) -> Result<BTreeMap<Realm, ShredRecord>, KeyError> {
        self.inner.shreds()
    }
    fn begin_destroy(&self, ids: &[KeyId], at_ms: u64) -> Result<(), KeyError> {
        if self.unrecorded.load(Ordering::SeqCst) {
            return Err(KeyError::Unavailable {
                detail: "the key table did not record the destruction".into(),
            });
        }
        // Taken out first: the statement asks this table itself.
        let then = self.then.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(then) = then {
            then();
        }
        self.inner.begin_destroy(ids, at_ms)
    }
    fn pending_destroys(&self) -> Result<Vec<KeyId>, KeyError> {
        self.inner.pending_destroys()
    }
    fn doomed(&self, id: KeyId) -> Result<bool, KeyError> {
        self.inner.doomed(id)
    }
    fn epochs(&self, realm: Realm) -> Result<Vec<KeyEpoch>, KeyError> {
        self.inner.epochs(realm)
    }
    fn keys(&self, realm: Realm) -> Result<Vec<KeyId>, KeyError> {
        self.inner.keys(realm)
    }
    fn realms(&self) -> Result<Vec<Realm>, KeyError> {
        self.inner.realms()
    }
    fn reserve_streams(&self, id: KeyId, n: u32) -> Result<std::ops::Range<u32>, KeyError> {
        self.inner.reserve_streams(id, n)
    }
    fn record_sealed_directory(&self, dir: &str) -> Result<(), KeyError> {
        self.inner.record_sealed_directory(dir)
    }
    fn sealed_directories(&self) -> Result<BTreeSet<String>, KeyError> {
        self.inner.sealed_directories()
    }
    fn record_opt_in(&self, dir: &str) -> Result<(), KeyError> {
        self.inner.record_opt_in(dir)
    }
    fn opt_ins(&self) -> Result<BTreeSet<String>, KeyError> {
        self.inner.opt_ins()
    }
}

/// A store sealed at rest over a [`BeforeTheRecord`] table.
fn store_before_the_record() -> (Store, Arc<BeforeTheRecord>) {
    let rng = Arc::new(SystemKeyRng::new());
    let table = Arc::new(BeforeTheRecord {
        inner: MemoryKeyTable::new(),
        then: Mutex::new(None),
        unrecorded: AtomicBool::new(false),
    });
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [7u8; 32])], rng.clone())),
        Arc::clone(&table) as Arc<dyn KeyTable>,
        rng,
        KeyRingConfig::default(),
    ));
    (Store::with_at_rest(engram_store::AtRest::new(ring, Arc::new(|| 1_000))), table)
}

/// What a column key statement answered: a generation.
fn generation_in(made: &QueryResult) -> u32 {
    match made.rows.first().and_then(|row| row.get(1)) {
        Some(Value::Int(g)) => u32::try_from(*g).expect("a generation"),
        _ => panic!("a generation: {:?}", made.rows),
    }
}

/// `DROP NAMESPACE 1 FOR REALM 7`, asked and approved, with `src` run by
/// realm 7's administrator after the drop read the graph's catalogue and
/// before it was recorded, and — unless `record` — the key table recording no
/// destruction from then on: the drop's answer, and `src`'s.
fn dropped_around(
    admin: &Arc<Administration>,
    table: &Arc<BeforeTheRecord>,
    src: &'static str,
    record: bool,
) -> (Result<QueryResult, AdminRefusal>, Result<QueryResult, AdminRefusal>) {
    let id = pending_id(&by(admin, &key_admin("kate"), "DROP NAMESPACE 1 FOR REALM 7"));
    let answer = Arc::new(Mutex::new(None));
    let (inside, said, t) = (Arc::clone(admin), Arc::clone(&answer), Arc::clone(table));
    *table.then.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(move || {
        *said.lock().unwrap_or_else(|e| e.into_inner()) = Some(run(&inside, &tad(), src));
        if !record {
            t.unrecorded.store(true, Ordering::SeqCst);
        }
    }));
    let dropped = approved(admin, &key_admin("omar"), &id);
    table.unrecorded.store(false, Ordering::SeqCst);
    let answered = answer
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .expect("the statement landed inside the drop");
    (dropped, answered)
}

/// A namespace's drop beneath its graph's column keys: a key made after the
/// drop read the graph's catalogue, and before the drop was recorded, is
/// destroyed with it; a column key statement past its checks when the drop
/// lands is refused by name where it commits; and a generation made while
/// the drop ran whose destruction the key table did not record keeps the
/// graph's column catalogue, which the next start deletes once it has
/// destroyed that generation.
fn a_namespace_dropped_beneath_its_column_keys() {
    let (store, table) = store_before_the_record();
    let (admin, _graph) = serving(&store, 20);
    by(&admin, &tad(), "CREATE COLUMN KEY hr ON GRAPH 7/1");
    let (dropped, made) = dropped_around(&admin, &table, "CREATE COLUMN KEY late ON GRAPH 7/1", true);
    dropped.unwrap_or_else(|r| panic!("the drop: {}", r.message));
    let late = generation_in(&made.unwrap_or_else(|r| panic!("the key made inside the drop: {}", r.message)));
    assert!(destroyed(&store, late), "a column key made while its namespace was dropped is live after the drop");

    let store = sealed_store();
    let (admin, _graph) = serving(&store, 20);
    by(&admin, &tad(), "CREATE COLUMN KEY hr ON GRAPH 7/1");
    let id = pending_id(&by(&admin, &key_admin("kate"), "DROP NAMESPACE 1 FOR REALM 7"));
    let dropped = Mutex::new(None);
    let between = Between::new(|| {
        *dropped.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(approved(&admin, &key_admin("omar"), &id).map(|_| ()).map_err(|r| r.message));
    });
    let r = audited_as(&admin, &tad(), &statement("CREATE COLUMN KEY late ON GRAPH 7/1"), &between)
        .expect_err("a column key made in a namespace dropped after its checks");
    dropped
        .into_inner()
        .unwrap_or_else(|e| e.into_inner())
        .expect("the drop landed between the statement's checks and its commit")
        .unwrap_or_else(|e| panic!("the drop: {e}"));
    assert!(
        r.message.contains("namespace 1 of realm 7 was dropped") && r.message.contains("nothing was changed"),
        "{}",
        r.message
    );

    let (store, table) = store_before_the_record();
    let (admin, _graph) = serving(&store, 20);
    by(&admin, &tad(), "CREATE COLUMN KEY hr ON GRAPH 7/1");
    let (dropped, rotated) = dropped_around(&admin, &table, "ROTATE COLUMN KEY hr ON GRAPH 7/1", false);
    let r = dropped.expect_err("a drop that left a generation's destruction unrecorded answered success");
    assert!(r.message.contains("The next start finishes it"), "{}", r.message);
    let late = generation_in(&rotated.unwrap_or_else(|r| panic!("the rotation inside the drop: {}", r.message)));
    assert!(!destroyed(&store, late), "the control: generation {late} is live");
    drop(admin);
    let (_admin, _graph, said) = restarted(&store);
    assert!(destroyed(&store, late), "the next start left generation {late} live: {said:?}");
    assert!(
        said.iter().any(|s| s.contains("deleted the column catalogue of graph 7/1")),
        "the next start left the dropped graph's column catalogue: {said:?}"
    );
}

/// A `PENDING` property — an `ENCRYPT` a stop interrupted, its backfill not
/// begun — whose key's drop could not delete the values in the clear: it is
/// recorded `SHREDDED`, and an `ENCRYPT` of it is refused while they wait.
fn a_shredded_property_with_values_in_the_clear() {
    const N: i64 = 20;
    let store = sealed_store();
    ring(&store).provision(GRAPH.0, 1_000).expect("realm 7's key");
    let k = ring(&store).create_column_key(GRAPH.0, 1_000).expect("a column key");
    let key = CatalogueRow::ColumnKey {
        realm: GRAPH.0,
        ns: GRAPH.1,
        name: "hr".into(),
        generations: vec![k.epoch.0],
    };
    let salary = CatalogueRow::EncryptedProperty {
        realm: GRAPH.0,
        ns: GRAPH.1,
        property: "salary".into(),
        searchable: false,
        key: "hr".into(),
        audit_reads: false,
        state: ColumnPhase::Pending,
    };
    plant(&store, &[(&key, &[0xC1; 16]), (&salary, &[0xC2; 16])]);
    let (admin, graph) = serving(&store, N);
    let id = pending_id(&by(&admin, &key_admin("kate"), "DROP COLUMN KEY hr ON GRAPH 7/1 CASCADE"));
    // The property's installed rule moves under the deletion, which stops.
    graph.set_column_rewrite_hook_for_test(Some(Arc::new(|g: &Graph| {
        g.set_columns(engram_graph::ColumnCatalog::default()).expect("columns");
    })));
    let failed = approved(&admin, &key_admin("omar"), &id).expect_err("the deletion was stopped");
    assert!(failed.message.contains("SHREDDED"), "{}", failed.message);
    assert_eq!(column(&admin, "salary").map(|c| c.state), Some(ColumnPhase::Shredded));
    assert_eq!(graph.plaintext_count("salary").expect("counted"), N as u64, "the control: the values are still in the clear");
    by(&admin, &tad(), "CREATE COLUMN KEY hr2 ON GRAPH 7/1");
    let r = refused(&admin, &tad(), "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr2");
    assert!(r.message.contains("shredded") && r.message.contains("still in the clear"), "{}", r.message);
}

/// A reseal's last step deletes its record, and then asks for the purge of
/// the copies it replaced — the values and blind rows under the destroyed
/// generations, whose blind rows' keys are never sealed. A stop between the
/// two left no record that the purge was owed, and the next start, finding
/// no reseal to finish, asked for none: the old blind rows stayed in the
/// files for good. The purge is owed beside the store's log before the
/// record's delete commits (the follow-up L-844).
#[test]
fn a_reseals_purge_is_owed_before_its_record_is_deleted() {
    let dir = std::env::temp_dir().join(format!("engram-reseal-owed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let wal = dir.join("engram.wal");
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [7u8; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::open_wal_with(&wal, Some(engram_store::AtRest::new(ring, Arc::new(|| 1_000)))).expect("open");
    let (admin, _graph) = serving(&store, 30);
    by(&admin, &tad(), "CREATE COLUMN KEY hr ON GRAPH 7/1");
    by(&admin, &tad(), "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr");
    let id = pending_id(&by(&admin, &tad(), "ROTATE COLUMN KEY hr ON GRAPH 7/1 RESEAL"));
    // Whatever was owed before is served: what the stop leaves is the
    // reseal's alone.
    store.take_history_purge();
    let pass = store.history_purge_pass();
    store.history_purge_done(pass);
    let record = engram_store::history_purge_record(&wal);
    assert!(!record.exists(), "a purge owed before the reseal");
    let stopped = with_crash_at("admin.between_a_reseals_end_and_its_purge", || approved(&admin, &key_admin("omar"), &id));
    assert!(stopped.is_err(), "the reseal never reached its end: {:?}", stopped.map(|r| r.map(|q| q.rows).map_err(|e| e.message)));
    assert!(record.exists(), "the reseal's record was deleted before its purge was owed: a stop there loses the purge");
    drop((admin, store));
    let _ = std::fs::remove_dir_all(&dir);
}
