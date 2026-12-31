#![allow(clippy::disallowed_methods)]
//! Every grant this release takes is enforced end to end, and every other is
//! refused when it is made (remediation gate G2; plan H3, phase B, and M16).
//!
//! The matrix test is driven by `engram_authz::ENFORCEMENT` itself: for each
//! pair it marks enforced, a grant admits a statement and a deny bites; for
//! each it marks a deny only, the deny bites and the grant is refused; for
//! each it marks not enforced, both are refused. A pair added to the matrix
//! with no behaviour case here fails the test, so no pair is enforced by
//! assertion alone. The named tests after it are the plan's: a write below the
//! graph held to the grants on labels, types and properties; a delete that
//! needs DELETE; a procedure call that needs what its mode and scope say; a
//! grant conditioned on the principal's attributes; and an attribute past its
//! bound, which refuses the LOGON instead of being cut.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use engram_audit::AuditEvent;
use engram_authz::{
    Action, AttrPredicate, AuthError, AuthMethod, Authenticator, Credentials, ENFORCEMENT, Effect, Enforcement,
    Grant, LoginThrottle, PolicySnapshot, Principal, PrincipalParts, Resource, ResourceKind, ThrottleConfig,
    not_enforced,
};
use engram_bolt::{AuditRefused, AuditSink, AuditTicket, BookmarkKey, BoltServer, Decoder, GraphResolver, Pack, ResolveError, SessionSecurity};
use engram_crypto::column::Mode;
use engram_crypto::{Dek, DeterministicKeyRng, KeyEpoch, KeyId, KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable};
use engram_cypher::{Value, parse_statement};
use engram_graph::{CheckpointReport, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const REALM: Realm = Realm(1);
const NS: Namespace = Namespace(1);
/// A second graph of the realm, which a statement reads through `USE
/// NAMESPACE 2`: three people.
const NS2: Namespace = Namespace(2);

// ─── The rig ────────────────────────────────────────────────────────────────

/// Who may log on, and what each holds: `subject -> (roles, attributes)`.
type Accounts = BTreeMap<String, (BTreeSet<String>, BTreeMap<String, BTreeSet<String>>)>;

/// One account as a rig is given it: `(subject, roles, attributes)`.
type Account<'a> = (&'a str, &'a [&'a str], &'a [(&'a str, &'a [&'a str])]);

/// Local accounts that need no password hashing: the password is `pw`.
struct Known(Accounts);

impl Authenticator for Known {
    fn accepts(&self, c: &Credentials<'_>) -> bool {
        matches!(c, Credentials::Basic { .. })
    }
    fn authenticate(&self, c: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
        let Credentials::Basic { principal, password } = *c else {
            return Err(AuthError::Malformed);
        };
        let (roles, attrs) = self.0.get(principal).filter(|_| password == "pw").ok_or(AuthError::Unauthenticated)?;
        Ok(Principal::new(PrincipalParts {
            subject: principal.into(),
            issuer: "local".into(),
            realms: [REALM].into_iter().collect(),
            roles: roles.clone(),
            attrs: attrs.clone(),
            authenticated_at_ms: now_ms,
            method: Some(AuthMethod::Local),
            ..PrincipalParts::default()
        }))
    }
}

/// Every record taken.
#[derive(Default)]
struct Recorded(Mutex<Vec<AuditEvent>>, Mutex<Vec<Filed>>);

/// How a record of a CSV file was filed: the connection, the realm, who, and the
/// share it was charged to.
type Filed = (u64, Realm, Option<String>, engram_bolt::AuditShare);

impl AuditSink for Recorded {
    fn record(&self, _: u64, _: Realm, _: Option<&Principal>, e: AuditEvent) -> Result<Option<AuditTicket>, AuditRefused> {
        self.0.lock().expect("lock").push(e);
        Ok(None)
    }

    fn record_charged(
        &self,
        connection: u64,
        realm: Realm,
        actor: Option<&Principal>,
        charge: engram_bolt::Charge<'_>,
        e: AuditEvent,
    ) -> Result<Option<AuditTicket>, AuditRefused> {
        if matches!(e, AuditEvent::Import(_)) {
            let who = actor.map(|p| p.subject().to_string());
            self.1.lock().expect("lock").push((connection, realm, who, charge.share));
        }
        self.record(connection, realm, actor, e)
    }
}

/// A server's CSV directory, for a rig that has none: one file a graph, a
/// record for each namespace's number.
struct CsvOf;

struct CsvText(Vec<u8>);

impl engram_graph::csv_source::CsvSource for CsvOf {
    fn open(
        &self,
        _: Realm,
        ns: Namespace,
        url: &str,
    ) -> Result<Box<dyn engram_graph::csv_source::CsvFile>, engram_graph::csv_source::CsvRefusal> {
        match url {
            "people.csv" => Ok(Box::new(CsvText("x\n".repeat(ns.0 as usize).into_bytes()))),
            _ => Err(engram_graph::csv_source::CsvRefusal::NoFile),
        }
    }
}

impl engram_graph::csv_source::CsvFile for CsvText {
    fn identity(&self) -> engram_graph::csv_source::CsvIdentity {
        engram_graph::csv_source::CsvIdentity { volume: 1, index: 1, bytes: 0, changed: 0 }
    }
    fn read(&mut self, into: &mut [u8]) -> Result<usize, engram_graph::csv_source::CsvRefusal> {
        let n = into.len().min(self.0.len());
        into[..n].copy_from_slice(&self.0[..n]);
        self.0.drain(..n);
        Ok(n)
    }
}

/// A server's export directory, for a rig that has none: what an export
/// writes is counted, and kept nowhere. Each file it is asked to create is
/// counted too.
struct KeptFiles(Arc<AtomicUsize>);

struct KeptFile(u64);

impl engram_graph::export::ExportSink for KeptFiles {
    fn create(
        &self,
        file: &engram_graph::export::ExportFile<'_>,
    ) -> Result<Box<dyn engram_graph::export::ExportWriter>, String> {
        assert!(!file.name.is_empty());
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(KeptFile(0)))
    }
}

impl engram_graph::export::ExportWriter for KeptFile {
    fn record(&mut self, _json: &[u8]) -> Result<(), String> {
        self.0 += 1;
        Ok(())
    }
    fn finish(self: Box<Self>, rows: u64) -> Result<engram_graph::export::ExportWritten, String> {
        assert_eq!(self.0, rows);
        Ok(engram_graph::export::ExportWritten { path: "kept".into(), key: Some("the rig's".into()), note: None })
    }
    fn abandon(self: Box<Self>) {}
}

/// One graph and one policy: ann and bob are people, ann knows bob and pays
/// the payroll node, and eve is an employee whose `salary` and `email` are
/// encrypted columns.
struct Rig {
    graph: Arc<Graph>,
    /// Namespace 2 of the realm, which sessions may read through `USE`.
    other: Arc<Graph>,
    security: Arc<SessionSecurity>,
    audit: Arc<Recorded>,
    checkpoints: Arc<AtomicUsize>,
    /// The files an export has been given to write.
    exports: Arc<AtomicUsize>,
}

fn g(role: &str, effect: Effect, action: Action, resource: Resource) -> Grant {
    Grant::new(role, effect, action, resource).expect("the model takes it")
}

fn allow(role: &str, action: Action, resource: Resource) -> Grant {
    g(role, Effect::Allow, action, resource)
}

fn deny(role: &str, action: Action, resource: Resource) -> Grant {
    g(role, Effect::Deny, action, resource)
}

fn realm() -> Resource {
    Resource::Realm(REALM)
}

fn graph() -> Resource {
    Resource::Namespace(REALM, NS)
}

fn graph2() -> Resource {
    Resource::Namespace(REALM, NS2)
}

fn label(l: &str) -> Resource {
    Resource::Label { realm: REALM, ns: NS, label: l.into() }
}

fn reltype(t: &str) -> Resource {
    Resource::RelType { realm: REALM, ns: NS, rel_type: t.into() }
}

fn property(p: &str) -> Resource {
    Resource::Property { realm: REALM, ns: NS, property: p.into() }
}

fn procedure(p: &str) -> Resource {
    Resource::Procedure(p.into())
}

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|x| x.to_string()).collect()
}

impl Rig {
    /// `grants` to the roles they name, each declared; `accounts` as
    /// `(subject, roles, attributes)`.
    fn new(grants: Vec<Grant>, accounts: &[Account<'_>]) -> Rig {
        let mut snap = PolicySnapshot::new();
        let mut declared = BTreeSet::new();
        let builtin = |r: &str| engram_authz::BuiltinRole::parse(r).is_some();
        for gr in &grants {
            if !builtin(gr.role()) && declared.insert(gr.role().to_string()) {
                snap.declare_role(gr.role(), None).expect("role");
            }
        }
        for (_, roles, _) in accounts {
            for r in *roles {
                if !builtin(r) && declared.insert(r.to_string()) {
                    snap.declare_role(r, None).expect("role");
                }
            }
        }
        for gr in grants {
            snap.grant(gr).expect("grant");
        }
        let accounts: Accounts = accounts
            .iter()
            .map(|(who, roles, attrs)| {
                (
                    who.to_string(),
                    (set(roles), attrs.iter().map(|(k, vs)| (k.to_string(), set(vs))).collect()),
                )
            })
            .collect();

        // At rest, so the graph can encrypt a column.
        let rng = Arc::new(DeterministicKeyRng::from_seed(9));
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng.clone(),
            KeyRingConfig::default(),
        ));
        ring.provision(REALM, 1).expect("tenant key");
        let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
        let other = Arc::new(Graph::new(store.clone(), REALM, NS2));
        let graph = Arc::new(Graph::new(store, REALM, NS));
        let mut cat = ColumnCatalog::default();
        for (name, mode) in [("salary", Mode::Randomized), ("email", Mode::Searchable)] {
            let k = ring.create_column_key(REALM, 1).expect("column key");
            cat.columns.insert(name.to_string(), ColumnDef { mode, keys: vec![k], audit_reads: false, state: ColumnPhase::Active });
        }
        graph.set_columns(cat).expect("columns");
        let all = ColumnGrants { decrypt: set(&["salary", "email"]), search: set(&["salary", "email"]) };
        let seed = parse_statement(
            "CREATE (ann:Person {name: 'ann', ssn: 1}), (bob:Person {name: 'bob', ssn: 2}), \
             (pay:Payroll {name: 'pay'}), (:Emp {name: 'eve', salary: 100, email: 'eve@x'}), \
             (ann)-[:KNOWS]->(bob), (ann)-[:MOORS_AT]->(pay)",
        )
        .expect("seed parses");
        graph
            .with_columns(&all, || engram_graph::run_query(&graph, &seed, BTreeMap::new()))
            .expect("keys")
            .0
            .expect("seeded");
        let people = parse_statement("CREATE (:Person {name: 'cy'}), (:Person {name: 'di'}), (:Person {name: 'ed'})")
            .expect("seed parses");
        engram_graph::run_query(&other, &people, BTreeMap::new()).expect("seeded");
        other.set_export_sink(Some(Arc::new(KeptFiles(Arc::new(AtomicUsize::new(0))))));
        other.set_csv_source(Some(Arc::new(CsvOf)));
        graph.set_csv_source(Some(Arc::new(CsvOf)));
        let checkpoints = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&checkpoints);
        let exports = Arc::new(AtomicUsize::new(0));
        graph.set_export_sink(Some(Arc::new(KeptFiles(Arc::clone(&exports)))));
        graph.set_checkpoint_hook(Some(Arc::new(move || {
            counted.fetch_add(1, Ordering::Relaxed);
            Ok(CheckpointReport { spilled: 0, segments: 0, resident: 0, tail: 0 })
        })));

        let clock = Arc::new(AtomicU64::new(1_000_000));
        let policy = Arc::new(snap);
        let audit = Arc::new(Recorded::default());
        let dek = Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)), &*rng).expect("key");
        let c = Arc::clone(&clock);
        let security = Arc::new(SessionSecurity {
            authenticator: Arc::new(Known(accounts)),
            policy: Arc::new(move || Arc::clone(&policy)),
            clock: Arc::new(move || c.load(Ordering::Relaxed)),
            throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
            audit: Arc::clone(&audit) as Arc<dyn AuditSink>,
            bookmarks: Arc::new(BookmarkKey::new(&dek)),
            max_token_lifetime_ms: None,
            default_namespace: NS,
            admin: None,
            admin_step_up: true,
            prepare: None,
            keys_unavailable: None,
            limits: None,
            certificate_revoked: None,
        });
        Rig { graph, other, security, audit, checkpoints, exports }
    }

    fn session(&self, who: &str) -> Result<BoltServer, (String, String)> {
        self.session_hello(who, map(&[]))
    }

    /// A session whose HELLO names the rig's graph: what a principal whose
    /// grants span realms (a server administrator who is also a tenant's)
    /// must do to be bound to one.
    fn as_in(&self, who: &str) -> BoltServer {
        let hello = map(&[("realm", Value::Int(i64::from(REALM.0))), ("namespace", Value::Int(i64::from(NS.0)))]);
        self.session_hello(who, hello).unwrap_or_else(|e| panic!("{who} logs on to the graph: {e:?}"))
    }

    fn session_hello(&self, who: &str, hello: Pack) -> Result<BoltServer, (String, String)> {
        let g = Arc::clone(&self.graph);
        let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
            if (r, n) == (REALM, NS) { Ok(Arc::clone(&g)) } else { Err(ResolveError::NotServed) }
        });
        let o = Arc::clone(&self.other);
        let sources: Arc<engram_bolt::SourceResolver> = Arc::new(move |r: Realm, n: Namespace| {
            if (r, n) == (REALM, NS2) { Ok(Arc::clone(&o)) } else { Err(ResolveError::NotServed) }
        });
        let mut s = BoltServer::routed(resolver, Arc::clone(&self.graph));
        s.set_sources(sources);
        s.set_security(Arc::clone(&self.security));
        s.set_peer_addr("10.0.0.7".into());
        s.feed(&V54).expect("handshake");
        let r = replies(&s.feed(&msg(0x01, vec![hello])).expect("hello"));
        assert_eq!(r[0].0, 0x70, "HELLO");
        let r = replies(
            &s.feed(&msg(0x6A, vec![map(&[("scheme", st("basic")), ("principal", st(who)), ("credentials", st("pw"))])]))
                .expect("logon"),
        );
        match &r[0] {
            (0x70, _) => Ok(s),
            (_, f) => Err(failure(f)),
        }
    }

    fn as_(&self, who: &str) -> BoltServer {
        self.session(who).unwrap_or_else(|e| panic!("{who} logs on: {e:?}"))
    }

    /// What the graph holds, read with no session in the way.
    fn engine(&self, q: &str) -> Vec<Vec<Value>> {
        let all = ColumnGrants { decrypt: set(&["salary", "email"]), search: set(&["salary", "email"]) };
        let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        self.graph
            .with_columns(&all, || engram_graph::run_query(&self.graph, &stmt, BTreeMap::new()))
            .expect("keys")
            .0
            .unwrap_or_else(|e| panic!("{q}: {e}"))
            .rows
    }

    /// How many openings of a CSV file are on the record, refused ones too.
    fn csv_openings(&self) -> usize {
        self.audit.0.lock().expect("lock").iter().filter(|e| matches!(e, AuditEvent::Import(_))).count()
    }

    fn denials(&self) -> Vec<String> {
        self.audit
            .0
            .lock()
            .expect("lock")
            .iter()
            .filter_map(|e| match e {
                AuditEvent::Denied { action, .. } => Some(action.clone()),
                _ => None,
            })
            .collect()
    }
}

// ─── The wire ───────────────────────────────────────────────────────────────

const V54: [u8; 20] = [0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

fn st(v: &str) -> Value {
    Value::Str(v.into())
}

/// `(tag, fields)` per reply message.
fn replies(bytes: &[u8]) -> Vec<(u8, Vec<Value>)> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
        at += 2;
        if size == 0 {
            if let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() {
                out.push((tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect()));
            }
            payload.clear();
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

fn failure(fields: &[Value]) -> (String, String) {
    let text = |k: &str| match fields.first() {
        Some(Value::Map(m)) => match m.get(k) {
            Some(Value::Str(c)) => c.clone(),
            _ => String::new(),
        },
        _ => String::new(),
    };
    (text("code"), text("message"))
}

/// RUN and PULL: the records, or the failure's `(code, message)` — the
/// session reset after it.
fn run(s: &mut BoltServer, q: &str) -> Result<Vec<Vec<Value>>, (String, String)> {
    let mut b = msg(0x10, vec![Pack::Value(st(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    let r = replies(&s.feed(&b).expect("run"));
    if r[0].0 != 0x70 {
        let f = failure(&r[0].1);
        assert_eq!(replies(&s.feed(&msg(0x0F, vec![])).expect("reset"))[0].0, 0x70, "RESET");
        return Err(f);
    }
    let rows = r
        .iter()
        .filter(|(tag, _)| *tag == 0x71)
        .map(|(_, f)| match f.first() {
            Some(Value::List(l)) => l.to_vec(),
            other => panic!("a record that is not a list: {other:?}"),
        })
        .collect();
    match r.last() {
        Some((0x70, _)) => Ok(rows),
        Some((_, f)) => Err(failure(f)),
        None => panic!("no reply to {q}"),
    }
}

fn ok(s: &mut BoltServer, q: &str) -> Vec<Vec<Value>> {
    run(s, q).unwrap_or_else(|(c, m)| panic!("{q}: {c}: {m}"))
}

/// A refusal of `q` for want of a privilege, naming `named`.
fn forbidden(s: &mut BoltServer, q: &str, named: &str) {
    match run(s, q) {
        Ok(rows) => panic!("{q} was answered: {rows:?}"),
        Err((code, m)) => {
            assert_eq!(code, "Neo.ClientError.Security.Forbidden", "{q}: {m}");
            assert!(m.contains(named), "{q}: the refusal names {named}: {m}");
        }
    }
}

/// A refusal of `q` for want of DECRYPT on `property`, and for no other rule
/// that would name it.
fn undecrypted(s: &mut BoltServer, q: &str, property: &str) {
    forbidden(s, q, property);
    forbidden(s, q, "this session holds no DECRYPT on");
}

/// A LOGON refused because the identity may open no graph it asked for.
fn opens_no_graph(rig: &Rig, who: &str, why: &str) {
    let (code, m) = rig.session(who).err().unwrap_or_else(|| panic!("{who}: {why}"));
    assert_eq!(code, "Neo.ClientError.Security.Unauthorized", "{who}: {m}");
    assert!(m.contains("may not open the requested graph"), "{who} was refused for another reason: {m}");
}

fn int(v: i64) -> Vec<Vec<Value>> {
    vec![vec![Value::Int(v)]]
}

// ─── The matrix ─────────────────────────────────────────────────────────────

/// One behaviour case: the positive half (a grant admits what it names) and
/// the negative half (a deny forbids it), each on a graph of its own.
struct Case {
    /// The allow half: `None` for a pair whose allow grants nothing.
    positive: Option<fn()>,
    /// The deny half.
    negative: fn(),
}

/// The behaviour case of every pair the matrix takes, by pair. Adding a pair
/// to `ENFORCEMENT` without one here fails the matrix test.
fn case(action: Action, kind: ResourceKind) -> Option<Case> {
    use ResourceKind as K;
    let c = |positive: fn(), negative: fn()| Some(Case { positive: Some(positive), negative });
    let deny_only = |negative: fn()| Some(Case { positive: None, negative });
    match (action, kind) {
        (Action::Read, K::Realm) => c(read_on_the_realm, read_denied_on_the_realm),
        (Action::Read, K::Namespace) => c(read_on_the_graph, read_denied_on_the_graph),
        (Action::Read, K::Label) => c(read_on_a_label, read_denied_on_a_label),
        (Action::Read, K::RelType) => c(read_on_a_type, read_denied_on_a_type),
        (Action::Read, K::Property) => deny_only(read_denied_on_a_property),
        (Action::Write, K::Realm) => c(write_on_the_realm, write_denied_on_the_realm),
        (Action::Write, K::Namespace) => c(write_on_the_graph, write_denied_on_the_graph),
        (Action::Write, K::Label) => c(write_on_a_label, write_denied_on_a_label),
        (Action::Write, K::RelType) => c(write_on_a_type, write_denied_on_a_type),
        (Action::Write, K::Property) => deny_only(write_denied_on_a_property),
        (Action::Delete, K::Realm) => c(delete_on_the_realm, delete_denied_on_the_realm),
        (Action::Delete, K::Namespace) => c(delete_on_the_graph, delete_denied_on_the_graph),
        (Action::SchemaWrite, K::Realm) => c(schema_on_the_realm, schema_denied_on_the_realm),
        (Action::SchemaWrite, K::Namespace) => c(schema_on_the_graph, schema_denied_on_the_graph),
        (Action::Execute, K::Server) => deny_only(execute_denied_on_the_server),
        (Action::Execute, K::Procedure) => deny_only(execute_denied_on_a_procedure),
        (Action::Decrypt, K::Property) => c(decrypt_on_a_property, decrypt_denied_on_a_property),
        (Action::Search, K::Property) => c(search_on_a_property, search_denied_on_a_property),
        (Action::Trace, K::Server) => c(trace_on_the_server, trace_denied_on_the_server),
        (Action::Export, K::Realm) => c(export_on_the_realm, export_denied_on_the_realm),
        (Action::Export, K::Namespace) => c(export_on_the_graph, export_denied_on_the_graph),
        (Action::Import, K::Realm) => c(import_on_the_realm, import_denied_on_the_realm),
        (Action::Import, K::Namespace) => c(import_on_the_graph, import_denied_on_the_graph),
        _ => None,
    }
}

#[test]
fn every_pair_the_matrix_takes_is_enforced_and_every_other_is_refused() {
    let mut ran = 0;
    for (action, row) in ENFORCEMENT {
        for (i, kind) in ResourceKind::ALL.into_iter().enumerate() {
            let e = row[i];
            match e {
                Enforcement::Refused => {
                    assert!(case(action, kind).is_none(), "{action:?} on {kind:?}: a case for a pair the model refuses");
                }
                Enforcement::NotEnforced => {
                    assert!(case(action, kind).is_none(), "{action:?} on {kind:?} has a case but is not enforced");
                    for effect in [Effect::Allow, Effect::Deny] {
                        assert!(
                            not_enforced(effect, action, kind).is_some(),
                            "{effect:?} {action:?} on {kind:?} is refused when it is made"
                        );
                    }
                }
                Enforcement::Enforced | Enforcement::DenyOnly => {
                    let c = case(action, kind).unwrap_or_else(|| {
                        panic!("{action:?} on {kind:?} is marked {e:?} and has no behaviour case: add one")
                    });
                    assert_eq!(not_enforced(Effect::Deny, action, kind), None, "{action:?} on {kind:?}: a deny is taken");
                    (c.negative)();
                    match (e, c.positive) {
                        (Enforcement::Enforced, Some(p)) => {
                            assert_eq!(not_enforced(Effect::Allow, action, kind), None);
                            p();
                        }
                        (Enforcement::DenyOnly, None) => {
                            assert!(
                                not_enforced(Effect::Allow, action, kind).is_some(),
                                "GRANT {action:?} on {kind:?} grants nothing, so it is refused when it is made"
                            );
                        }
                        (e, p) => panic!("{action:?} on {kind:?} is {e:?} and its case has a positive half: {}", p.is_some()),
                    }
                    ran += 1;
                }
            }
        }
    }
    assert!(ran >= 19, "every enforced pair ran its case ({ran})");
}

// READ

fn read_on_the_realm() {
    let rig = Rig::new(vec![allow("r", Action::Read, realm())], &[("u", &["r"], &[])]);
    assert_eq!(ok(&mut rig.as_("u"), "MATCH (n:Person) RETURN count(n)"), int(2));
}

fn read_denied_on_the_realm() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), deny("d", Action::Read, realm())],
        &[("u", &["r", "d"], &[])],
    );
    // A deny of every graph binds none: the LOGON is refused.
    opens_no_graph(&rig, "u", "a principal denied its realm opens no graph in it");
}

fn read_on_the_graph() {
    let rig = Rig::new(vec![allow("r", Action::Read, graph())], &[("u", &["r"], &[])]);
    assert_eq!(ok(&mut rig.as_("u"), "MATCH (n:Person) RETURN count(n)"), int(2));
}

fn read_denied_on_the_graph() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, realm()), deny("d", Action::Read, graph())],
        &[("u", &["r", "d"], &[])],
    );
    opens_no_graph(&rig, "u", "a principal denied the graph does not open it");
}

fn read_on_a_label() {
    let rig = Rig::new(vec![allow("r", Action::Read, label("Person"))], &[("u", &["r"], &[])]);
    assert_eq!(ok(&mut rig.as_("u"), "MATCH (n) RETURN count(n)"), int(2), "only the people");
}

fn read_denied_on_a_label() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), deny("d", Action::Read, label("Person"))],
        &[("u", &["r", "d"], &[])],
    );
    assert_eq!(ok(&mut rig.as_("u"), "MATCH (n:Person) RETURN count(n)"), int(0));
}

fn read_on_a_type() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, label("Person")), allow("r", Action::Read, reltype("KNOWS"))],
        &[("u", &["r"], &[])],
    );
    assert_eq!(ok(&mut rig.as_("u"), "MATCH ()-[r]->() RETURN count(r)"), int(1));
}

fn read_denied_on_a_type() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), deny("d", Action::Read, reltype("KNOWS"))],
        &[("u", &["r", "d"], &[])],
    );
    assert_eq!(ok(&mut rig.as_("u"), "MATCH ()-[r:KNOWS]->() RETURN count(r)"), int(0));
}

fn read_denied_on_a_property() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), deny("d", Action::Read, property("ssn"))],
        &[("u", &["r", "d"], &[])],
    );
    let mut s = rig.as_("u");
    forbidden(&mut s, "MATCH (n:Person) WHERE n.ssn = 1 RETURN count(n)", "ssn");
    assert_eq!(ok(&mut s, "MATCH (n:Person {name: 'ann'}) RETURN n.ssn"), vec![vec![Value::Null]]);
}

// WRITE

fn write_on_the_realm() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, realm()), allow("r", Action::Write, realm())],
        &[("u", &["r"], &[])],
    );
    ok(&mut rig.as_("u"), "CREATE (:Person {name: 'cy'})");
    assert_eq!(rig.engine("MATCH (n:Person) RETURN count(n)"), int(3));
}

fn write_denied_on_the_realm() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), allow("r", Action::Write, graph()), deny("d", Action::Write, realm())],
        &[("u", &["r", "d"], &[])],
    );
    forbidden(&mut rig.as_("u"), "CREATE (:Person {name: 'cy'})", "write");
    assert_eq!(rig.engine("MATCH (n:Person) RETURN count(n)"), int(2));
}

fn write_on_the_graph() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), allow("r", Action::Write, graph())],
        &[("u", &["r"], &[])],
    );
    ok(&mut rig.as_("u"), "MATCH (n:Person {name: 'ann'}) SET n.age = 30");
    assert_eq!(rig.engine("MATCH (n:Person {name: 'ann'}) RETURN n.age"), int(30));
}

fn write_denied_on_the_graph() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, realm()), allow("r", Action::Write, realm()), deny("d", Action::Write, graph())],
        &[("u", &["r", "d"], &[])],
    );
    forbidden(&mut rig.as_("u"), "MATCH (n:Person {name: 'ann'}) SET n.age = 30", "write");
    assert_eq!(rig.engine("MATCH (n:Person {name: 'ann'}) RETURN n.age"), vec![vec![Value::Null]]);
}

fn write_on_a_label() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), allow("r", Action::Write, label("Person"))],
        &[("u", &["r"], &[])],
    );
    ok(&mut rig.as_("u"), "MATCH (n:Person {name: 'ann'}) SET n.age = 30");
    assert_eq!(rig.engine("MATCH (n:Person {name: 'ann'}) RETURN n.age"), int(30));
}

fn write_denied_on_a_label() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), allow("r", Action::Write, graph()), deny("d", Action::Write, label("Payroll"))],
        &[("u", &["r", "d"], &[])],
    );
    forbidden(&mut rig.as_("u"), "MATCH (n:Payroll) SET n.age = 30", "Payroll");
    assert_eq!(rig.engine("MATCH (n:Payroll) RETURN n.age"), vec![vec![Value::Null]]);
}

fn write_on_a_type() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), allow("r", Action::Write, reltype("KNOWS"))],
        &[("u", &["r"], &[])],
    );
    ok(&mut rig.as_("u"), "MATCH ()-[r:KNOWS]->() SET r.since = 2020");
    assert_eq!(rig.engine("MATCH ()-[r:KNOWS]->() RETURN r.since"), int(2020));
}

fn write_denied_on_a_type() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), allow("r", Action::Write, graph()), deny("d", Action::Write, reltype("MOORS_AT"))],
        &[("u", &["r", "d"], &[])],
    );
    forbidden(&mut rig.as_("u"), "MATCH ()-[r:MOORS_AT]->() SET r.amount = 1", "MOORS_AT");
    assert_eq!(rig.engine("MATCH ()-[r:MOORS_AT]->() RETURN r.amount"), vec![vec![Value::Null]]);
}

fn write_denied_on_a_property() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), allow("r", Action::Write, graph()), deny("d", Action::Write, property("ssn"))],
        &[("u", &["r", "d"], &[])],
    );
    forbidden(&mut rig.as_("u"), "MATCH (n:Person {name: 'ann'}) SET n.ssn = 9", "ssn");
    assert_eq!(rig.engine("MATCH (n:Person {name: 'ann'}) RETURN n.ssn"), int(1));
}

// DELETE

fn delete_on_the_realm() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, realm()), allow("r", Action::Delete, realm())],
        &[("u", &["r"], &[])],
    );
    ok(&mut rig.as_("u"), "MATCH (n:Person {name: 'bob'}) DETACH DELETE n");
    assert_eq!(rig.engine("MATCH (n:Person) RETURN count(n)"), int(1));
}

fn delete_denied_on_the_realm() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), allow("r", Action::Write, graph()), deny("d", Action::Delete, realm())],
        &[("u", &["r", "d"], &[])],
    );
    forbidden(&mut rig.as_("u"), "MATCH (n:Person {name: 'bob'}) DETACH DELETE n", "delete");
    assert_eq!(rig.engine("MATCH (n:Person) RETURN count(n)"), int(2));
}

fn delete_on_the_graph() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), allow("r", Action::Delete, graph())],
        &[("u", &["r"], &[])],
    );
    ok(&mut rig.as_("u"), "MATCH ()-[r:KNOWS]->() DELETE r");
    assert_eq!(rig.engine("MATCH ()-[r:KNOWS]->() RETURN count(r)"), int(0));
}

fn delete_denied_on_the_graph() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), allow("r", Action::Write, graph()), deny("d", Action::Delete, graph())],
        &[("u", &["r", "d"], &[])],
    );
    forbidden(&mut rig.as_("u"), "MATCH ()-[r:KNOWS]->() DELETE r", "delete");
    assert_eq!(rig.engine("MATCH ()-[r:KNOWS]->() RETURN count(r)"), int(1));
}

// SCHEMA

fn schema_on_the_realm() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, realm()), allow("r", Action::SchemaWrite, realm())],
        &[("u", &["r"], &[])],
    );
    ok(&mut rig.as_("u"), "CREATE INDEX people FOR (n:Person) ON (n.name)");
}

fn schema_denied_on_the_realm() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), allow("r", Action::SchemaWrite, graph()), deny("d", Action::SchemaWrite, realm())],
        &[("u", &["r", "d"], &[])],
    );
    forbidden(&mut rig.as_("u"), "CREATE INDEX people FOR (n:Person) ON (n.name)", "schema");
}

fn schema_on_the_graph() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), allow("r", Action::SchemaWrite, graph())],
        &[("u", &["r"], &[])],
    );
    ok(&mut rig.as_("u"), "CREATE INDEX people FOR (n:Person) ON (n.name)");
}

fn schema_denied_on_the_graph() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, realm()), allow("r", Action::SchemaWrite, realm()), deny("d", Action::SchemaWrite, graph())],
        &[("u", &["r", "d"], &[])],
    );
    forbidden(&mut rig.as_("u"), "CREATE INDEX people FOR (n:Person) ON (n.name)", "schema");
}

// EXECUTE

fn execute_denied_on_the_server() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), deny("d", Action::Execute, Resource::Server)],
        &[("u", &["r", "d"], &[]), ("v", &["r"], &[])],
    );
    forbidden(&mut rig.as_("u"), "CALL db.labels()", "EXECUTE");
    assert!(!ok(&mut rig.as_("v"), "CALL db.labels()").is_empty(), "the control: without the deny it answers");
}

fn execute_denied_on_a_procedure() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), deny("d", Action::Execute, procedure("db.labels"))],
        &[("u", &["r", "d"], &[])],
    );
    let mut s = rig.as_("u");
    forbidden(&mut s, "CALL db.labels()", "`db.labels`: EXECUTE on it is denied");
    assert!(!ok(&mut s, "CALL db.relationshipTypes()").is_empty(), "another procedure still answers");
}

/// `ai.text.embed` sends a text where `ai.text.embedBatch` sends a list of
/// them: a deny on the procedure holds for the function, wherever in a
/// statement it stands, and the function is not listed to who may not call it.
/// Nobody else is asked anything new: their statement fails for want of a
/// provider, which this graph has none of.
#[test]
fn a_deny_on_embedding_a_list_holds_for_embedding_one_text() {
    for denied in [procedure("ai.text.embedbatch"), Resource::Server] {
        let rig = Rig::new(
            vec![
                allow("r", Action::Read, graph()),
                allow("r", Action::Write, graph()),
                deny("d", Action::Execute, denied),
            ],
            &[("u", &["r", "d"], &[]), ("v", &["r"], &[])],
        );
        let (mut u, mut v) = (rig.as_("u"), rig.as_("v"));
        for q in [
            "RETURN ai.text.embed('a', 'p')",
            "MATCH (n:Person) WHERE ai.text.embed(n.name, 'p') IS NULL RETURN n",
            "MATCH (n:Person) RETURN COUNT { MATCH (m:Person) WHERE AI.Text.Embed(m.name, 'p') IS NULL }",
            "MATCH (n:Person) SET n.v = ai.text.embed(n.name, 'p')",
            "CALL ai.text.embedBatch(['a'], 'p') YIELD vector RETURN vector",
        ] {
            forbidden(&mut u, q, "ai.text.embed");
            forbidden(&mut u, q, "EXECUTE on");
            let (code, why) = run(&mut v, q).expect_err("THE CONTROL: there is no provider");
            assert!(why.contains("no embedding provider"), "THE CONTROL: {q}: {code} {why}");
        }
        // A listing's tail sends nothing, whoever asks for it.
        for q in [
            "SHOW INDEXES YIELD name WHERE ai.text.embed(name, 'p') IS NULL",
            "SHOW FUNCTIONS YIELD name RETURN [x IN [name] | AI.Text.Embed(x, 'p')] AS v",
            "SHOW TRANSACTIONS YIELD username ORDER BY ai.text.embed(username, 'p')",
        ] {
            for s in [&mut u, &mut v] {
                let (code, why) = run(s, q).expect_err("a listing's tail sends a text");
                assert!(why.contains("sends nothing to an embedding provider"), "a listing's tail: {q}: {code} {why}");
            }
        }
        let listed = "SHOW FUNCTIONS YIELD name WHERE name = 'ai.text.embed'";
        assert!(ok(&mut u, listed).is_empty(), "a function that may not be called is listed");
        assert_eq!(ok(&mut v, listed).len(), 1, "THE CONTROL: the function is listed");
        assert_eq!(ok(&mut u, "RETURN size('abc')"), int(3), "no other function is held to it");
    }
}

// DECRYPT and SEARCH

fn decrypt_on_a_property() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), allow("r", Action::Decrypt, property("salary"))],
        &[("u", &["r"], &[])],
    );
    assert_eq!(ok(&mut rig.as_("u"), "MATCH (n:Emp) RETURN n.salary"), int(100));
}

fn decrypt_denied_on_a_property() {
    let rig = Rig::new(
        vec![
            allow("r", Action::Read, graph()),
            allow("r", Action::Decrypt, property("salary")),
            deny("d", Action::Decrypt, property("salary")),
        ],
        &[("u", &["r", "d"], &[])],
    );
    undecrypted(&mut rig.as_("u"), "MATCH (n:Emp) RETURN n.salary", "salary");
}

fn search_on_a_property() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), allow("r", Action::Search, property("email"))],
        &[("u", &["r"], &[])],
    );
    assert_eq!(ok(&mut rig.as_("u"), "MATCH (n:Emp) WHERE n.email = 'eve@x' RETURN count(n)"), int(1));
}

fn search_denied_on_a_property() {
    let rig = Rig::new(
        vec![
            allow("r", Action::Read, graph()),
            allow("r", Action::Search, property("email")),
            deny("d", Action::Search, property("email")),
        ],
        &[("u", &["r", "d"], &[])],
    );
    undecrypted(&mut rig.as_("u"), "MATCH (n:Emp) WHERE n.email = 'eve@x' RETURN count(n)", "email");
}

// TRACE

/// Whether the trace marker was ignored for `who`, read from this thread's
/// trace: a traced statement runs inside its own trace.
fn marker_ignored(rig: &Rig, who: &str) -> bool {
    let mut s = rig.as_(who);
    let (r, trace) = engram_observe::with_trace(|| run(&mut s, "/* engram:trace */ RETURN 1"));
    assert!(r.is_ok(), "{who}: the statement succeeds either way: {r:?}");
    trace.counters().get("bolt.trace marker ignored: tracing not permitted").copied().unwrap_or(0) == 1
}

/// [`marker_ignored`], for a server administrator: its session reads no
/// tenant's data, even through a role that grants it (remediation plan
/// M13), so the statement it traces is the server's own procedure — which
/// runs either way, and over this rig's in-memory graph then finds nothing
/// to checkpoint.
fn marker_ignored_for_the_server_administrator(rig: &Rig, who: &str) -> bool {
    let mut s = rig.as_(who);
    let (r, trace) = engram_observe::with_trace(|| run(&mut s, "/* engram:trace */ CALL engram.checkpoint()"));
    let ran = match &r {
        Ok(_) => true,
        Err((code, m)) => code != "Neo.ClientError.Security.Forbidden" && m.contains("not served from a paged store"),
    };
    assert!(ran, "{who}: the statement runs either way: {r:?}");
    trace.counters().get("bolt.trace marker ignored: tracing not permitted").copied().unwrap_or(0) == 1
}

/// A file export on the server: EXPORT on the graph or its realm, beside
/// the READ its mode needs. Streaming to the client needs only the READ.
const FILE_EXPORT: &str = "CALL engram.export.file('Person', 'people.jsonl') YIELD rows RETURN rows";

/// [`FILE_EXPORT`] of namespace 2, from a session on namespace 1: the file
/// holds namespace 2's data, so the EXPORT it needs is on namespace 2.
const FILE_EXPORT_OF_NS2: &str =
    "CALL { USE NAMESPACE 2 CALL engram.export.file('Person', 'two.jsonl') YIELD rows RETURN rows } RETURN rows";

/// `NS` has one record in its file, and `NS2` two.
const CSV: &str = "LOAD CSV FROM 'people.csv' AS row RETURN count(row) AS n";
const CSV_OF_NS2: &str = "CALL { USE NAMESPACE 2 LOAD CSV FROM 'people.csv' AS row RETURN count(row) AS n } RETURN n";

/// Without IMPORT a session is told so and nothing of a file: one that is
/// there, one that is not and what is no name are refused in the same words, at
/// any nesting, and the refusal is on the record.
fn csv_forbidden(rig: &Rig, who: &str) {
    let before = rig.denials().iter().filter(|a| *a == "IMPORT").count();
    let said = |q: &str| match run(&mut rig.as_(who), q) {
        Ok(rows) => panic!("{q} was answered: {rows:?}"),
        Err(e) => e,
    };
    let first = said(CSV);
    assert!(first.0 == "Neo.ClientError.Security.Forbidden" && first.1.contains("IMPORT"), "{first:?}");
    let asked = [
        "LOAD CSV FROM 'none.csv' AS row RETURN count(row) AS n",
        "LOAD CSV FROM '../../etc/passwd' AS row RETURN count(row) AS n",
        "CALL engram.load.csv('people.csv') YIELD row RETURN count(row) AS n",
        "UNWIND [1] AS i CALL { UNWIND [1] AS j CALL { LOAD CSV FROM 'people.csv' AS row RETURN count(row) AS n } RETURN n } RETURN n",
    ];
    for q in asked {
        assert_eq!(said(q), first, "{q}: told another thing");
    }
    let refused = rig.denials().iter().filter(|a| *a == "IMPORT").count() - before;
    assert_eq!(refused, asked.len() + 1, "a refusal is not on the record");
    assert_eq!(rig.csv_openings(), 0, "a file was opened for a session without the right");
}

fn import_on_the_realm() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, realm()), allow("w", Action::Write, realm()), allow("i", Action::Import, realm())],
        &[("u", &["r", "i"], &[]), ("v", &["r", "w"], &[])],
    );
    csv_forbidden(&rig, "v");
    forbidden(&mut rig.as_("v"), CSV_OF_NS2, "IMPORT");
    assert_eq!(ok(&mut rig.as_("u"), CSV), int(1));
    assert_eq!(ok(&mut rig.as_("u"), CSV_OF_NS2), int(2));
    assert_eq!(rig.csv_openings(), 2, "each opening is on the record");
    // One it has the right to and that is not there: said, and on the record.
    let gone = run(&mut rig.as_("u"), "LOAD CSV FROM 'none.csv' AS row RETURN row").expect_err("no such file");
    assert!(gone.1.contains("no readable file"), "{gone:?}");
    assert_eq!(rig.csv_openings(), 3);
}

/// A file opened by a statement that did not come to its end, a panic's among
/// them, is recorded as the next one on its thread begins, whoever's that is: as
/// nobody's, under the realm whose file it was. The next session's principal is
/// not said to have read another tenant's file, and its trail holds no word of it.
#[test]
fn a_csv_file_a_statement_left_behind_is_recorded_by_the_next_as_nobodys() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, realm()), allow("i", Action::Import, realm())],
        &[("u", &["r", "i"], &[])],
    );
    let theirs = Graph::new(Store::new(), Realm(7), NS);
    theirs.set_csv_source(Some(Arc::new(CsvOf)));
    // The engine asked past the server, as if the server had not lived to ask
    // what it had opened. On this thread, where the session runs too.
    let q = parse_statement("LOAD CSV FROM 'people.csv' AS row RETURN row").expect("parses");
    engram_graph::run_query(&theirs, &q, BTreeMap::new()).expect("read");
    assert_eq!(rig.csv_openings(), 0, "the premise");
    // The next is of another realm, and opens a file of its own.
    let mut u = rig.as_("u");
    assert_eq!(ok(&mut u, CSV), int(1));
    assert_eq!(rig.csv_openings(), 2, "an opening is on no record");
    let filed = rig.audit.1.lock().expect("lock").clone();
    let server = engram_bolt::AuditShare::Realm(engram_authz::SYSTEM_REALM);
    assert_eq!(filed[0], (engram_bolt::NO_CONNECTION, Realm(7), None, server), "a file left behind is said to be another's");
    assert_eq!((filed[1].1, filed[1].2.as_deref()), (REALM, Some("u")), "its own is its own");
    let said: Vec<(String, String, bool)> = rig
        .audit
        .0
        .lock()
        .expect("lock")
        .iter()
        .filter_map(|e| match e {
            AuditEvent::Import(i) => Some((i.graph.0.clone(), i.ended.clone(), i.statement.0 == [0; 32])),
            _ => None,
        })
        .collect();
    let end = "read to its end";
    let left = format!("left by a statement that did not come to its end: {end}");
    assert_eq!(said, [("7/1".to_string(), left, true), ("1/1".to_string(), end.to_string(), false)]);
    assert_eq!(ok(&mut u, "RETURN 1 AS n"), int(1));
    assert_eq!(rig.csv_openings(), 2, "it is recorded once");
}

fn import_denied_on_the_realm() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), allow("i", Action::Import, graph()), deny("d", Action::Import, realm())],
        &[("u", &["r", "i", "d"], &[])],
    );
    csv_forbidden(&rig, "u");
}

fn import_on_the_graph() {
    let rig = Rig::new(
        vec![
            allow("r", Action::Read, realm()),
            allow("i", Action::Import, graph()),
            allow("j", Action::Import, graph2()),
            allow("x", Action::Export, realm()),
        ],
        &[("u", &["r", "i"], &[]), ("v", &["r", "x"], &[]), ("w", &["r", "i", "j"], &[])],
    );
    // EXPORT is another right.
    csv_forbidden(&rig, "v");
    assert_eq!(ok(&mut rig.as_("u"), CSV), int(1));
    forbidden(&mut rig.as_("u"), CSV_OF_NS2, "IMPORT");
    assert_eq!(ok(&mut rig.as_("w"), CSV_OF_NS2), int(2));
    // It writes nothing: a session that may only read may use it, and what
    // it may not write it may not write with it.
    forbidden(&mut rig.as_("u"), "LOAD CSV FROM 'people.csv' AS row CREATE (:Person {name: row[0]})", "write");
}

fn import_denied_on_the_graph() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, realm()), allow("i", Action::Import, realm()), deny("d", Action::Import, graph())],
        &[("u", &["r", "i", "d"], &[])],
    );
    csv_forbidden(&rig, "u");
}

fn export_on_the_realm() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), allow("r", Action::Read, graph2()), allow("x", Action::Export, realm())],
        &[("u", &["r", "x"], &[]), ("v", &["r"], &[])],
    );
    assert_eq!(ok(&mut rig.as_("u"), FILE_EXPORT), int(2));
    forbidden(&mut rig.as_("v"), FILE_EXPORT, "EXPORT");
    // The stream to the client is a read.
    assert_eq!(ok(&mut rig.as_("v"), "CALL engram.export.nodes('Person') YIELD id RETURN count(id)"), int(2));
    // EXPORT on the realm reaches its every graph, the one read through
    // `USE` too; READ alone on it reaches no file of its data.
    assert_eq!(ok(&mut rig.as_("u"), FILE_EXPORT_OF_NS2), int(3));
    forbidden(&mut rig.as_("v"), FILE_EXPORT_OF_NS2, "EXPORT");
}

fn export_denied_on_the_realm() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), allow("x", Action::Export, graph()), deny("d", Action::Export, realm())],
        &[("u", &["r", "x", "d"], &[])],
    );
    forbidden(&mut rig.as_("u"), FILE_EXPORT, "EXPORT");
}

fn export_on_the_graph() {
    let rig = Rig::new(
        vec![
            allow("r", Action::Read, graph()),
            allow("r", Action::Read, graph2()),
            allow("x", Action::Export, graph()),
            allow("y", Action::Export, graph2()),
        ],
        &[("u", &["r", "x"], &[]), ("v", &["r"], &[]), ("w", &["r", "x", "y"], &[])],
    );
    assert_eq!(ok(&mut rig.as_("u"), FILE_EXPORT), int(2));
    forbidden(&mut rig.as_("v"), FILE_EXPORT, "EXPORT");
    // EXPORT on its own graph and READ on namespace 2 write no file of
    // namespace 2's data: the grant is the graph's whose data the file
    // holds. Refused by name, and on the record.
    let before = rig.denials().iter().filter(|a| *a == "EXPORT").count();
    forbidden(&mut rig.as_("u"), FILE_EXPORT_OF_NS2, "EXPORT");
    assert!(
        rig.denials().iter().filter(|a| *a == "EXPORT").count() > before,
        "the refused export of namespace 2 is not on the record: {:?}",
        rig.denials()
    );
    assert_eq!(ok(&mut rig.as_("w"), FILE_EXPORT_OF_NS2), int(3));
    // Nor through a statement text a call runs, which runs under the
    // federation of the statement that calls it.
    let mut s = rig.as_("u");
    let bm = bookmark(&mut s);
    let through = format!(
        "CALL {{ USE NAMESPACE 2 MATCH (p:Person) RETURN count(p) AS c }} \
         CALL engram.snapshot.run('{bm}', \"{FILE_EXPORT_OF_NS2}\") YIELD value RETURN c, value.rows"
    );
    forbidden(&mut s, &through, "EXPORT");
}

fn export_denied_on_the_graph() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, realm()), allow("x", Action::Export, realm()), deny("d", Action::Export, graph())],
        &[("u", &["r", "x", "d"], &[])],
    );
    forbidden(&mut rig.as_("u"), FILE_EXPORT, "EXPORT");
    // A deny on namespace 2 bites through `USE` as well, under the realm's
    // allow, while the session's own graph still exports.
    let rig = Rig::new(
        vec![allow("r", Action::Read, realm()), allow("x", Action::Export, realm()), deny("d", Action::Export, graph2())],
        &[("u", &["r", "x", "d"], &[])],
    );
    assert_eq!(ok(&mut rig.as_("u"), FILE_EXPORT), int(2));
    forbidden(&mut rig.as_("u"), FILE_EXPORT_OF_NS2, "EXPORT");
}

fn trace_on_the_server() {
    let rig = Rig::new(
        vec![allow("r", Action::Read, graph()), allow("t", Action::Trace, Resource::Server)],
        &[("u", &["r", "t"], &[]), ("v", &["r"], &[])],
    );
    assert!(!marker_ignored(&rig, "u"), "a grant of TRACE honours the marker");
    assert!(marker_ignored(&rig, "v"), "the control: without it, the marker is ignored");
}

fn trace_denied_on_the_server() {
    let rig = Rig::new(
        vec![
            allow("r", Action::Read, graph()),
            allow("t", Action::Trace, Resource::Server),
            deny("d", Action::Trace, Resource::Server),
        ],
        &[("u", &["r", "t", "d"], &[]), ("admin", &["r", "server_admin", "d"], &[])],
    );
    assert!(marker_ignored(&rig, "u"), "a deny beats the grant");
    assert!(marker_ignored_for_the_server_administrator(&rig, "admin"), "and the server administrator's own right");
}

// ─── The plan's named tests ─────────────────────────────────────────────────

/// `DENY WRITE … NODES Payroll`, `… RELATIONSHIPS PAYS` and `… PROPERTIES
/// ssn` were stored, listed as denied, and forbade nothing (H3). Each now
/// refuses every write it names — set, remove, create, label, delete — by
/// name, and leaves nothing behind; what they do not name still writes. A
/// grant of WRITE on a label or a type writes only that.
#[test]
fn a_deny_on_write_below_the_graph_is_enforced() {
    let rig = Rig::new(
        vec![
            allow("w", Action::Read, graph()),
            allow("w", Action::Write, graph()),
            deny("w", Action::Write, label("Payroll")),
            deny("w", Action::Write, reltype("MOORS_AT")),
            deny("w", Action::Write, property("ssn")),
            // So `SET n = …` is not refused first for the encrypted columns
            // it would replace.
            allow("w", Action::Decrypt, property("salary")),
            allow("w", Action::Decrypt, property("email")),
            allow("p", Action::Read, graph()),
            allow("p", Action::Write, label("Person")),
            allow("k", Action::Read, graph()),
            allow("k", Action::Write, reltype("KNOWS")),
        ],
        &[("w", &["w"], &[]), ("p", &["p"], &[]), ("k", &["k"], &[])],
    );
    let before = rig.engine("MATCH (n) OPTIONAL MATCH (n)-[r]->() RETURN n, r ORDER BY id(n), id(r)");
    let mut w = rig.as_("w");
    for (q, named) in [
        ("MATCH (n:Payroll) SET n.x = 1", "Payroll"),
        ("MATCH (n:Payroll) REMOVE n.name", "Payroll"),
        ("MATCH (n:Payroll) SET n:Audited", "Payroll"),
        ("MATCH (n:Payroll) REMOVE n:Payroll", "Payroll"),
        ("MATCH (n:Person {name: 'bob'}) SET n:Payroll", "Payroll"),
        ("CREATE (:Payroll {name: 'more'})", "Payroll"),
        ("MATCH (n:Payroll) DETACH DELETE n", "Payroll"),
        ("MATCH ()-[r:MOORS_AT]->() SET r.amount = 1", "MOORS_AT"),
        ("MATCH ()-[r:MOORS_AT]->() DELETE r", "MOORS_AT"),
        ("MATCH (a {name: 'bob'}), (b {name: 'ann'}) CREATE (a)-[:MOORS_AT]->(b)", "MOORS_AT"),
        ("MATCH (n:Person {name: 'ann'}) SET n.ssn = 9", "ssn"),
        ("MATCH (n:Person {name: 'ann'}) REMOVE n.ssn", "ssn"),
        ("MATCH (n:Person {name: 'ann'}) SET n += {ssn: 9}", "ssn"),
        ("MATCH (n:Person {name: 'ann'}) SET n = {name: 'ann'}", "ssn"),
        ("CREATE (:Person {name: 'cy', ssn: 3})", "ssn"),
        ("MATCH ()-[r:KNOWS]->() SET r.ssn = 1", "ssn"),
        // A refusal part-way through a statement leaves none of it behind.
        ("CREATE (:Person {name: 'dee'}) WITH 1 AS x MATCH (n:Payroll) SET n.x = 1", "Payroll"),
    ] {
        forbidden(&mut w, q, named);
    }
    assert_eq!(
        rig.engine("MATCH (n) OPTIONAL MATCH (n)-[r]->() RETURN n, r ORDER BY id(n), id(r)"),
        before,
        "nothing was written"
    );
    assert!(rig.denials().iter().any(|a| a == "WRITE"), "each refusal is a denial on the record: {:?}", rig.denials());
    // What the denies do not name still writes.
    ok(&mut w, "MATCH (n:Person {name: 'ann'}) SET n.age = 30");
    ok(&mut w, "CREATE (:Person {name: 'cy'})");
    ok(&mut w, "MATCH (a {name: 'ann'}), (b {name: 'cy'}) CREATE (a)-[:KNOWS]->(b)");
    assert_eq!(rig.engine("MATCH (n:Person {name: 'ann'})-[:KNOWS]->(m) RETURN count(m)"), int(2));

    // A grant of WRITE on the people writes people, and nothing else.
    let mut p = rig.as_("p");
    ok(&mut p, "MATCH (n:Person {name: 'bob'}) SET n.age = 40");
    ok(&mut p, "CREATE (:Person {name: 'fay'})");
    forbidden(&mut p, "CREATE (:Company {name: 'acme'})", "Company");
    forbidden(&mut p, "MATCH (n:Payroll) SET n.x = 1", "Payroll");
    forbidden(&mut p, "MATCH (a {name: 'ann'}), (b {name: 'bob'}) CREATE (a)-[:KNOWS]->(b)", "KNOWS");
    forbidden(&mut p, "MATCH (n:Person {name: 'bob'}) REMOVE n:Person", "Person");
    forbidden(&mut p, "MATCH (n:Person {name: 'bob'}) DETACH DELETE n", "delete");
    assert_eq!(rig.engine("MATCH (n:Person {name: 'bob'}) RETURN n.age"), int(40));
    // And one on a type writes relationships of it, and no node.
    let mut k = rig.as_("k");
    ok(&mut k, "MATCH (a {name: 'bob'}), (b {name: 'ann'}) CREATE (a)-[:KNOWS]->(b)");
    forbidden(&mut k, "MATCH (n:Person {name: 'bob'}) SET n.age = 1", "Person");
    forbidden(&mut k, "CREATE (:Person {name: 'gus'})", "Person");
    assert_eq!(rig.engine("MATCH (:Person {name: 'bob'})-[:KNOWS]->(m) RETURN m.name"), vec![vec![st("ann")]]);
}

/// APOC's procedures that write are `CALL`s by their words and writes by what they do: a role that reads is refused
/// each, and so is a role that writes while its transaction or its statement is opened to read, with a `YIELD` and
/// without one. Each is taken from the same role opened to write, which shows the call itself is a good one.
#[test]
fn apocs_procedures_that_write_are_refused_to_whoever_only_reads() {
    let rig = Rig::new(
        vec![allow("reader", Action::Read, graph()), allow("writer", Action::Read, graph()), allow("writer", Action::Write, graph())],
        &[("reader", &["reader"], &[]), ("writer", &["writer"], &[])],
    );
    let everything = || {
        (
            rig.engine("MATCH (n) RETURN count(n), sum(size(labels(n))), sum(size(keys(n)))"),
            rig.engine("MATCH ()-[r]->() RETURN count(r), sum(size(keys(r)))"),
        )
    };
    let ends = "MATCH (a:Person {name: 'ann'}), (b:Person {name: 'bob'}) ";
    let calls = [
        ("CALL apoc.create.node(['Person'], {name: 'cy'})".to_string(), "node"),
        (format!("{ends}CALL apoc.create.relationship(a, 'KNOWS', {{}}, b)"), "rel"),
        (format!("{ends}CALL apoc.create.addLabels([a, b], ['Seen'])"), "node"),
        ("CALL apoc.merge.node(['Person'], {name: 'dee'})".to_string(), "node"),
        (format!("{ends}CALL apoc.merge.relationship(b, 'KNOWS', {{}}, {{}}, a)"), "rel"),
    ];
    let begin = |s: &mut BoltServer, mode: &str| {
        let r = replies(&s.feed(&msg(0x11, vec![map(&[("mode", st(mode))])])).expect("begin"));
        assert_eq!(r[0].0, 0x70, "BEGIN {mode}: {:?}", r[0].1);
    };
    for (call, column) in &calls {
        for q in [format!("{call} YIELD {column} RETURN count({column}) AS n"), format!("{call} RETURN 1 AS n")] {
            let before = everything();
            forbidden(&mut rig.as_("reader"), &q, "write");

            let mut writer = rig.as_("writer");
            begin(&mut writer, "r");
            let (code, m) = run(&mut writer, &q).expect_err("a write in a transaction opened to read");
            assert_eq!(code, "Neo.ClientError.Statement.AccessMode", "{q}: {m}");
            // The statement alone, with no transaction around it.
            let r = replies(&writer.feed(&msg(0x10, vec![Pack::Value(st(&q)), map(&[]), map(&[("mode", st("r"))])])).expect("run"));
            assert_eq!(r[0].0, 0x7F, "{q}: a write in read mode was accepted: {:?}", r[0].1);
            assert_eq!(failure(&r[0].1).0, "Neo.ClientError.Statement.AccessMode", "{q}");
            assert_eq!(replies(&writer.feed(&msg(0x0F, vec![])).expect("reset"))[0].0, 0x70, "RESET");
            assert_eq!(everything(), before, "`{q}` was refused, and wrote");

            begin(&mut writer, "w");
            ok(&mut writer, &q);
            assert_eq!(replies(&writer.feed(&msg(0x13, vec![])).expect("rollback"))[0].0, 0x70, "ROLLBACK");
            assert_eq!(everything(), before, "`{q}` was rolled back, and stayed");
        }
    }
    let before = everything();
    ok(&mut rig.as_("writer"), &format!("{} YIELD node RETURN count(node) AS n", calls[0].0));
    assert_ne!(everything(), before, "a role that writes makes the node");
}

/// A deny of EXECUTE on one of them refuses its call, however deep it stands, and nothing else: the same role writes
/// what the call would have, and calls the others. And a role that may write one label alone may call one for that label.
#[test]
fn a_deny_of_execute_reaches_a_procedure_that_is_read_as_its_clause() {
    let rig = Rig::new(
        vec![
            allow("writer", Action::Read, graph()),
            allow("writer", Action::Write, graph()),
            deny("no_making", Action::Execute, procedure("apoc.create.node")),
            deny("no_calling", Action::Execute, Resource::Server),
            allow("tagger", Action::Read, graph()),
            allow("tagger", Action::Write, label("Tag")),
        ],
        &[("barred", &["writer", "no_making"], &[]), ("mute", &["writer", "no_calling"], &[]), ("tagger", &["tagger"], &[])],
    );
    let made = || rig.engine("MATCH (t:Tag) RETURN count(t)");
    let mut barred = rig.as_("barred");
    for q in [
        "CALL apoc.create.node(['Tag'], {k: 1})",
        "CALL apoc.create.node(['Tag'], {k: 1}) YIELD node RETURN node.k AS k",
        "UNWIND [1] AS k CALL (k) { CALL apoc.create.node(['Tag'], {k: k}) YIELD node RETURN node } RETURN count(node) AS n",
        "RETURN 1 AS n UNION ALL CALL apoc.create.node(['Tag'], {k: 1}) YIELD node RETURN node.k AS n",
    ] {
        for s in [&mut barred, &mut rig.as_("mute")] {
            forbidden(s, q, "`apoc.create.node`: EXECUTE on it is denied");
        }
    }
    assert_eq!(made(), int(0));
    ok(&mut barred, "CREATE (:Tag {k: 1})");
    ok(&mut barred, "CALL apoc.merge.node(['Tag'], {k: 2}) YIELD node RETURN node.k AS k");
    assert_eq!(made(), int(2));

    let mut tagger = rig.as_("tagger");
    ok(&mut tagger, "CALL apoc.create.node(['Tag'], {k: 3}) YIELD node RETURN node.k AS k");
    assert_eq!(made(), int(3));
    forbidden(&mut tagger, "CALL apoc.create.node(['Person'], {k: 3}) YIELD node RETURN node.k AS k", "Person");
}

/// Deletes were writes: `DELETE` was never consulted, so a `DENY DELETE` did
/// nothing (H3). A statement that deletes now needs DELETE; a WRITE on the
/// graph gives it, as it always did, unless DELETE is denied; and DELETE with
/// READ runs a statement that only deletes, and no other write.
#[test]
fn a_delete_needs_delete_and_a_deny_of_it_bites() {
    let rig = Rig::new(
        vec![
            allow("reader", Action::Read, graph()),
            allow("remover", Action::Read, graph()),
            allow("remover", Action::Delete, graph()),
            allow("writer", Action::Read, graph()),
            allow("writer", Action::Write, graph()),
            allow("keeper", Action::Read, graph()),
            allow("keeper", Action::Write, graph()),
            deny("keeper", Action::Delete, graph()),
            // A WRITE on the realm, denied on this graph: no delete either.
            allow("barred", Action::Read, graph()),
            allow("barred", Action::Write, realm()),
            deny("barred", Action::Write, graph()),
        ],
        &[
            ("reader", &["reader"], &[]),
            ("remover", &["remover"], &[]),
            ("writer", &["writer"], &[]),
            ("keeper", &["keeper"], &[]),
            ("barred", &["barred"], &[]),
        ],
    );
    let people = || rig.engine("MATCH (n:Person) RETURN count(n)");
    // Reading is not deleting. The statement is refused for what it does,
    // before a row is matched: one that would delete nothing is refused too.
    forbidden(&mut rig.as_("reader"), "MATCH (n:Person {name: 'bob'}) DETACH DELETE n", "delete");
    forbidden(&mut rig.as_("reader"), "MATCH (n:Nobody) DETACH DELETE n", "delete");
    // WRITE without DELETE: the deny bites, the writes still land.
    let mut keeper = rig.as_("keeper");
    for q in [
        "MATCH (n:Person {name: 'bob'}) DETACH DELETE n",
        "MATCH ()-[r:KNOWS]->() DELETE r",
        "MATCH (n:Person {name: 'bob'}) FOREACH (x IN [n] | DETACH DELETE x)",
        "CALL { MATCH ()-[r:KNOWS]->() DELETE r RETURN count(*) AS gone } RETURN gone",
    ] {
        forbidden(&mut keeper, q, "delete");
    }
    ok(&mut keeper, "MATCH (n:Person {name: 'bob'}) SET n.age = 1");
    assert_eq!(people(), int(2));
    // A deny of WRITE forbids the delete a WRITE would have given.
    forbidden(&mut rig.as_("barred"), "MATCH (n:Person {name: 'bob'}) DETACH DELETE n", "delete");
    assert_eq!(people(), int(2));
    assert_eq!(rig.engine("MATCH ()-[r:KNOWS]->() RETURN count(r)"), int(1));
    // DELETE with READ: a statement that only deletes, and nothing else.
    let mut remover = rig.as_("remover");
    forbidden(&mut remover, "MATCH (n:Person {name: 'bob'}) SET n.gone = true DETACH DELETE n", "write");
    forbidden(&mut remover, "CREATE (:Person {name: 'x'})", "write");
    ok(&mut remover, "MATCH ()-[r:KNOWS]->() DELETE r");
    assert_eq!(rig.engine("MATCH ()-[r:KNOWS]->() RETURN count(r)"), int(0));
    // WRITE on the graph deletes, as before DELETE was its own action.
    ok(&mut rig.as_("writer"), "MATCH (n:Person {name: 'bob'}) DETACH DELETE n");
    assert_eq!(people(), int(1));
    assert!(rig.denials().iter().any(|a| a == "DELETE"), "the refusals are on the record: {:?}", rig.denials());
}

/// `EXECUTE` was never checked, so any writer ran `engram.checkpoint` —
/// store-wide seals, spills and WAL checkpoints for every tenant — and every
/// write-mode algorithm (H3, M16). A procedure call now needs what its mode
/// and scope say: a server-scoped one `server_admin`, never a tenant's; a
/// write-mode one WRITE; a read-mode one READ — and a `DENY EXECUTE` bites,
/// however deep the call is nested.
#[test]
fn a_procedure_needs_execute() {
    let rig = Rig::new(
        vec![
            allow("tenant", Action::Read, graph()),
            allow("tenant", Action::Write, graph()),
            allow("reader", Action::Read, graph()),
            allow("scribe", Action::Write, graph()),
            allow("barred", Action::Read, graph()),
            allow("barred", Action::Write, graph()),
            deny("barred", Action::Execute, procedure("db.labels")),
            // A procedure is named in any case, as a call names it.
            allow("shouty", Action::Read, graph()),
            deny("shouty", Action::Execute, procedure("DB.Labels")),
            // WRITE on the people only: the graph's result cache is not theirs.
            allow("drafter", Action::Read, graph()),
            allow("drafter", Action::Write, label("Person")),
        ],
        &[
            ("tenant", &["tenant"], &[]),
            ("reader", &["reader"], &[]),
            ("scribe", &["scribe"], &[]),
            ("barred", &["barred"], &[]),
            ("shouty", &["shouty"], &[]),
            ("drafter", &["drafter"], &[]),
            ("operator", &["server_admin"], &[]),
        ],
    );
    // A tenant writer is refused the store-wide checkpoint, which never runs.
    let mut tenant = rig.as_("tenant");
    forbidden(&mut tenant, "CALL engram.checkpoint()", "server_admin");
    forbidden(&mut tenant, "CALL { CALL engram.checkpoint() YIELD tail RETURN tail } RETURN tail", "server_admin");
    assert_eq!(rig.checkpoints.load(Ordering::Relaxed), 0, "the checkpoint never ran for a tenant");
    // The server administrator runs it.
    let mut operator = rig.as_("operator");
    assert_eq!(ok(&mut operator, "CALL engram.checkpoint() YIELD tail RETURN tail"), int(0));
    assert_eq!(rig.checkpoints.load(Ordering::Relaxed), 1);
    // A write-mode algorithm needs WRITE; its read modes need READ.
    let mut reader = rig.as_("reader");
    forbidden(&mut reader, "CALL engram.algo.degree.write({writeProperty: 'deg'})", "write");
    assert!(!ok(&mut reader, "CALL engram.algo.degree.stream() YIELD nodeId RETURN nodeId").is_empty());
    assert!(!ok(&mut tenant, "CALL engram.algo.degree.write({writeProperty: 'deg'})").is_empty());
    let mut scribe = rig.as_("scribe");
    forbidden(&mut scribe, "CALL db.labels()", "read");
    // A write-mode procedure needs WRITE on the whole graph: a `mutate`
    // publishes into, and `result.drop` empties, the graph's own result
    // cache, which a grant on some labels does not reach.
    assert!(!ok(&mut tenant, "CALL engram.algo.degree.mutate({mutateKey: 'deg'})").is_empty());
    let mut drafter = rig.as_("drafter");
    for q in [
        "CALL engram.algo.degree.mutate({mutateKey: 'deg'})",
        "CALL engram.algo.result.drop({mutateKey: 'deg'})",
        "CALL engram.algo.degree.write({writeProperty: 'deg'})",
    ] {
        forbidden(&mut drafter, q, "as a whole");
    }
    ok(&mut drafter, "MATCH (n:Person {name: 'ann'}) SET n.deg = 1");
    assert_eq!(ok(&mut reader, "CALL engram.algo.result.list() YIELD mutateKey RETURN mutateKey"), vec![vec![st("deg")]]);
    // A deny spelled `DB.Labels` bars `CALL db.labels()`, as the call is
    // resolved whatever its case.
    let mut shouty = rig.as_("shouty");
    forbidden(&mut shouty, "CALL db.labels()", "`db.labels`: EXECUTE on it is denied");
    assert!(!ok(&mut shouty, "CALL db.relationshipTypes()").is_empty(), "another procedure still answers");
    // A deny of EXECUTE bites wherever the call is.
    let mut barred = rig.as_("barred");
    for q in [
        "CALL db.labels()",
        "CALL { CALL db.labels() YIELD label RETURN label } RETURN label",
        "MATCH (n:Person) CALL { WITH n CALL db.labels() YIELD label RETURN label } RETURN label",
        "RETURN 1 AS x UNION CALL db.labels() YIELD label RETURN label AS x",
    ] {
        forbidden(&mut barred, q, "`db.labels`: EXECUTE on it is denied");
    }
    assert!(!ok(&mut barred, "CALL db.relationshipTypes()").is_empty(), "another procedure still answers");
    assert!(rig.denials().iter().any(|a| a == "EXECUTE"), "the refusals are on the record: {:?}", rig.denials());
}

/// A grant conditioned on the principal's attributes was taken and never
/// evaluated (H3; decision D16). It is now: an allow admits exactly the
/// principals whose attributes satisfy it, and a deny applies to those it
/// matches and to those it cannot decide — a missing attribute, or several
/// values where one was asked — so a missing attribute is never a way out.
#[test]
fn a_conditioned_grant_admits_only_matching_principals() {
    let dept = |v: &str| AttrPredicate::Eq("dept".into(), v.into());
    let rig = Rig::new(
        vec![
            allow("staff", Action::Read, graph()).when(vec![dept("hr")]).expect("one term"),
            allow("ops", Action::Read, graph())
                .when(vec![AttrPredicate::In("team".into(), set(&["red", "blue"]))])
                .expect("one term"),
            allow("cleared", Action::Read, graph()),
            deny("cleared", Action::Read, label("Payroll"))
                .when(vec![AttrPredicate::Eq("clearance".into(), "low".into())])
                .expect("one term"),
        ],
        &[
            ("hr", &["staff"], &[("dept", &["hr"])]),
            ("sales", &["staff"], &[("dept", &["sales"])]),
            ("nobody", &["staff"], &[]),
            ("both", &["staff"], &[("dept", &["hr", "sales"])]),
            ("red", &["ops"], &[("team", &["red"])]),
            ("green", &["ops"], &[("team", &["green"])]),
            ("high", &["cleared"], &[("clearance", &["high"])]),
            ("low", &["cleared"], &[("clearance", &["low"])]),
            ("unknown", &["cleared"], &[]),
        ],
    );
    let people = "MATCH (n:Person) RETURN count(n)";
    assert_eq!(ok(&mut rig.as_("hr"), people), int(2), "the condition holds");
    assert_eq!(ok(&mut rig.as_("red"), people), int(2), "an IN holds");
    for who in ["sales", "nobody", "both", "green"] {
        opens_no_graph(&rig, who, "the condition does not hold, so nothing is granted and no graph opens");
    }
    let payroll = "MATCH (n:Payroll) RETURN count(n)";
    assert_eq!(ok(&mut rig.as_("high"), payroll), int(1), "the deny's condition does not hold");
    assert_eq!(ok(&mut rig.as_("low"), payroll), int(0), "it holds, and the deny applies");
    assert_eq!(ok(&mut rig.as_("unknown"), payroll), int(0), "it cannot be decided, and the deny applies");
    assert_eq!(ok(&mut rig.as_("unknown"), people), int(2), "the rest of its read stands");
}

/// A principal's attributes were cut to their bounds when it was assembled,
/// so a condition could be decided on part of an attribute — a value dropped
/// for its length leaves one of two, and a two-valued attribute that answers
/// Unknown answered True (decision D16). An attribute past its bound now
/// refuses the LOGON, by name, and one within it logs on.
#[test]
fn an_oversized_attribute_refuses_the_logon() {
    let many: Vec<String> = (0..engram_authz::identity::MAX_ATTR_VALUES + 1).map(|i| format!("g{i}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let within = &many[..engram_authz::identity::MAX_ATTR_VALUES];
    let long = "x".repeat(engram_authz::identity::MAX_ATTR_BYTES + 1);
    let rig = Rig::new(
        vec![allow("staff", Action::Read, graph()).when(vec![AttrPredicate::Eq("dept".into(), "hr".into())]).expect("one term")],
        &[
            ("wide", &["staff"], &[("dept", &["hr"]), ("groups", &many)]),
            ("long", &["staff"], &[("dept", &["hr", &long])]),
            ("fits", &["staff"], &[("dept", &["hr"]), ("groups", within)]),
        ],
    );
    for who in ["wide", "long"] {
        let (code, m) = rig.session(who).err().unwrap_or_else(|| panic!("{who} logged on past an attribute's bound"));
        assert_eq!(code, "Neo.ClientError.Security.Unauthorized", "{who}: {m}");
        assert!(m.contains("attribute"), "{who}: the refusal says an attribute is past its bound: {m}");
    }
    assert_eq!(ok(&mut rig.as_("fits"), "MATCH (n:Person) RETURN count(n)"), int(2));
    let failures = rig
        .audit
        .0
        .lock()
        .expect("lock")
        .iter()
        .filter(|e| matches!(e, AuditEvent::AuthFailed { .. }))
        .count();
    assert_eq!(failures, 2, "each refusal is on the record");
}

/// The change feed (A5, at the rebase): open to a session that may read the
/// whole graph — its positions are the graph's own, sealed for the realm and
/// namespace — and refused, by the engine, to one held to any scope: what it
/// reads is every property's change, which no declaration can narrow. The
/// server administrator is bound to no graph, and is refused for that.
#[test]
fn the_change_feed_is_open_to_a_whole_graph_reader_and_refused_to_a_scoped_one() {
    let rig = Rig::new(
        vec![
            allow("reader", Action::Read, graph()),
            allow("reader", Action::Write, graph()),
            deny("hidden", Action::Read, property("ssn")),
        ],
        &[("reader", &["reader"], &[]), ("scoped", &["reader", "hidden"], &[]), ("operator", &["server_admin"], &[])],
    );
    let mut reader = rig.as_("reader");
    let cur = match ok(&mut reader, "CALL db.cdc.current() YIELD id RETURN id").remove(0).remove(0) {
        Value::Str(c) => c,
        other => panic!("{other:?}"),
    };
    assert!(cur.starts_with("eg3c:"), "sealed for the realm and namespace: {cur}");
    ok(&mut reader, "CREATE (:Person {name: 'cy', ssn: 3})");
    let rows = ok(&mut reader, &format!("CALL db.cdc.query('{cur}') YIELD id, txId, event RETURN id, txId, event.operation"));
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(matches!(&rows[0][0], Value::Str(id) if id.starts_with("eg3c:")), "{rows:?}");
    assert!(matches!(&rows[0][1], Value::Str(tx) if tx.starts_with("eg3:")), "a transaction is a bookmark: {rows:?}");
    let mut scoped = rig.as_("scoped");
    forbidden(&mut scoped, &format!("CALL db.cdc.query('{cur}') YIELD id RETURN id"), "may read any property");
    let mut operator = rig.as_("operator");
    forbidden(&mut operator, "CALL db.cdc.current()", "bound to no graph");
}

/// The change feed under a scope that hides rows and denies no property (the
/// posture review's F069.c): a session that may not see `Payroll` nodes, or
/// `MOORS_AT` relationships, would read their changes in a feed of every change —
/// the node created, its labels, its properties. It is refused `db.cdc.query`
/// by name, for what the feed may read, and `db.cdc.current` by name, as any
/// procedure is that returns what no pattern bound, and is handed no event; a
/// whole-graph reader is handed the change.
#[test]
fn a_change_feed_is_refused_to_a_session_whose_scope_hides_a_label() {
    let rig = Rig::new(
        vec![
            allow("reader", Action::Read, graph()),
            allow("reader", Action::Write, graph()),
            deny("no_payroll", Action::Read, label("Payroll")),
            deny("no_pays", Action::Read, reltype("MOORS_AT")),
        ],
        &[("reader", &["reader"], &[]), ("label", &["reader", "no_payroll"], &[]), ("type", &["reader", "no_pays"], &[])],
    );
    let mut reader = rig.as_("reader");
    let cur = match ok(&mut reader, "CALL db.cdc.current() YIELD id RETURN id").remove(0).remove(0) {
        Value::Str(c) => c,
        other => panic!("{other:?}"),
    };
    ok(&mut reader, "MATCH (a:Person {name: 'bob'}) CREATE (a)-[:MOORS_AT]->(:Payroll {name: 'more'})");
    let feed = format!("CALL db.cdc.query('{cur}') YIELD id, event RETURN id, event.operation");
    assert!(!ok(&mut reader, &feed).is_empty(), "the reader is handed the change");
    for who in ["label", "type"] {
        let mut s = rig.as_(who);
        forbidden(&mut s, &feed, "`db.cdc.query` may read any property");
        forbidden(&mut s, "CALL db.cdc.current() YIELD id RETURN id", "`db.cdc.current`");
    }
}

/// The exports under a scope (the posture review's F206.d, and L-158 after
/// it): a session that may not see `Payroll` nodes, or may not read `ssn`,
/// is handed what its scope reads and nothing else. Each node is read as
/// `RETURN n` reads it, so `ssn` is in no row of the property-denied
/// session's export, and an export of the label the row-restricted session
/// cannot see is refused by name, before a row is read, with no file written;
/// an export of a label it sees is answered, to the client and to a file. A
/// whole-graph reader holding EXPORT is answered every one.
#[test]
fn a_scoped_session_is_refused_an_export_by_name() {
    let rig = Rig::new(
        vec![
            allow("reader", Action::Read, graph()),
            allow("exporter", Action::Export, graph()),
            deny("no_payroll", Action::Read, label("Payroll")),
            deny("no_ssn", Action::Read, property("ssn")),
        ],
        &[
            ("whole", &["reader", "exporter"], &[]),
            ("rows", &["reader", "exporter", "no_payroll"], &[]),
            ("props", &["reader", "exporter", "no_ssn"], &[]),
        ],
    );
    let people = "CALL engram.export.nodes('Person') YIELD id RETURN count(id)";
    let pay = "CALL engram.export.nodes('Payroll') YIELD id RETURN count(id)";
    let people_file = "CALL engram.export.file('Person', 'people.sealed') YIELD rows RETURN rows";
    let pay_file = "CALL engram.export.file('Payroll', 'pay.sealed') YIELD rows RETURN rows";
    let mut rows = rig.as_("rows");
    forbidden(&mut rows, pay, "may not read the label `Payroll`");
    forbidden(&mut rows, pay_file, "may not read the label `Payroll`");
    assert_eq!(rig.exports.load(Ordering::Relaxed), 0, "a refused export was given a file to write");
    assert_eq!(ok(&mut rows, people), int(2), "the people the scope shows");
    assert_eq!(ok(&mut rows, people_file), int(2), "the people the scope shows, to a file");
    assert_eq!(rig.exports.load(Ordering::Relaxed), 1, "the row-restricted session's one file");
    let mut props = rig.as_("props");
    let held = ok(&mut props, "CALL engram.export.nodes('Person') YIELD properties RETURN properties");
    assert_eq!(held.len(), 2, "every person, under a scope that denies only a property");
    for row in &held {
        match &row[0] {
            Value::Map(m) => assert!(!m.contains_key("ssn") && m.contains_key("name"), "a denied property exported: {m:?}"),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(ok(&mut props, pay), int(1));
    assert_eq!(ok(&mut props, people_file), int(2));
    let mut whole = rig.as_("whole");
    for (q, n) in [(people, 2), (pay, 1), (people_file, 2), (pay_file, 1)] {
        assert_eq!(ok(&mut whole, q), int(n), "{q}");
    }
    assert_eq!(rig.exports.load(Ordering::Relaxed), 4, "the files of every export answered");
}

/// A COMMIT runs under no session's scope, and tells a session no more of the constraint that refuses it than a
/// statement on its own does: its name where `SHOW CONSTRAINTS` lists it to the session, and otherwise that a
/// constraint refused the write. The code is one no driver runs again, nothing of the transaction stands, and the
/// session goes on after a RESET.
#[test]
fn a_commit_a_constraint_refuses_tells_a_session_only_what_it_is_shown() {
    let rig = Rig::new(
        vec![
            allow("reader", Action::Read, graph()),
            allow("schema", Action::SchemaWrite, graph()),
            allow("writer", Action::Write, graph()),
            deny("no_ssn", Action::Read, property("ssn")),
            allow("people", Action::Read, label("Person")),
        ],
        &[
            ("owner", &["reader", "schema", "writer"], &[]),
            ("props", &["reader", "writer", "no_ssn"], &[]),
            ("rows", &["people", "writer"], &[]),
        ],
    );
    let mut owner = rig.as_("owner");
    ok(&mut owner, "MATCH (n:Person {name: 'ann'}) SET n:Audit");
    ok(&mut owner, "CREATE CONSTRAINT has_ssn FOR (n:Person) REQUIRE n.ssn IS NOT NULL");
    ok(&mut owner, "CREATE CONSTRAINT ref_type FOR (n:Audit) REQUIRE n.ref IS :: INTEGER");
    let missing = ("CREATE (:Person {name: 'flo'})", "`Person`.`ssn` is required");
    let mistyped = ("MATCH (n:Person {name: 'ann'}) SET n.ref = 'x'", "`Audit`.`ref` must be INTEGER");
    const NOT_SHOWN: &str = "a constraint refused the write";
    for (who, (q, named), shown) in [
        ("owner", missing, true),
        ("owner", mistyped, true),
        ("props", missing, false),
        ("rows", mistyped, false),
    ] {
        let want = format!("constraint violation: {}", if shown { named } else { NOT_SHOWN });
        let mut s = rig.as_(who);
        let alone = run(&mut s, q).expect_err("the constraint holds");
        assert_eq!(replies(&s.feed(&msg(0x11, vec![map(&[])])).expect("begin"))[0].0, 0x70, "BEGIN");
        ok(&mut s, q);
        let r = replies(&s.feed(&msg(0x12, vec![])).expect("commit"));
        assert_eq!(r[0].0, 0x7F, "the COMMIT of `{q}` must fail: {r:?}");
        for (how, (code, message)) in [("a statement on its own", alone), ("a COMMIT", failure(&r[0].1))] {
            assert_eq!(code, "Neo.ClientError.Schema.ConstraintValidationFailed", "{who}, {how}: `{q}`: {message}");
            assert!(message.ends_with(&want), "{who}, {how}, was told otherwise than it is shown: `{q}`: {message}");
        }
        assert_eq!(replies(&s.feed(&msg(0x0F, vec![])).expect("reset"))[0].0, 0x70, "RESET");
        assert_eq!(ok(&mut s, "MATCH (n:Person) RETURN count(n)"), int(2), "{who}: the session goes on: `{q}`");
        assert_eq!(rig.engine("MATCH (n:Audit) RETURN n.ref"), vec![vec![Value::Null]], "{who}: `{q}`");
    }
}

/// Every catalogue entry that may read any property of the graph
/// (`PropertyReads::WholeGraph`: the change feed, and the check of a graph's
/// constraint markers), as the catalogue lists them, is refused by name to a session that hides a label, to one that
/// hides a relationship type and to one denied a property, and is answered to
/// a whole-graph reader. An entry added with no call here fails the test. The
/// exports read each entity as `RETURN n` reads it
/// (`PropertyReads::AsReturned`), so a scope holds them entity by entity
/// instead (`a_scoped_session_is_refused_an_export_by_name`).
#[test]
fn every_whole_graph_procedure_is_refused_to_a_row_restricted_or_property_denied_session() {
    let rig = Rig::new(
        vec![
            allow("reader", Action::Read, graph()),
            allow("reader", Action::Write, graph()),
            allow("reader", Action::Export, graph()),
            deny("no_payroll", Action::Read, label("Payroll")),
            deny("no_pays", Action::Read, reltype("MOORS_AT")),
            deny("no_ssn", Action::Read, property("ssn")),
        ],
        &[
            ("whole", &["reader"], &[]),
            ("label", &["reader", "no_payroll"], &[]),
            ("type", &["reader", "no_pays"], &[]),
            ("property", &["reader", "no_ssn"], &[]),
        ],
    );
    let mut whole = rig.as_("whole");
    let cur = match ok(&mut whole, "CALL db.cdc.current() YIELD id RETURN id").remove(0).remove(0) {
        Value::Str(c) => c,
        other => panic!("{other:?}"),
    };
    ok(&mut whole, "CREATE (:Person {name: 'cy', ssn: 3})");
    // A constraint for the check of constraint markers to answer a row of.
    engram_graph::run_stmt(
        &rig.graph,
        &engram_cypher::parse_any("CREATE CONSTRAINT person_ssn FOR (p:Person) REQUIRE p.ssn IS UNIQUE").expect("parses"),
        BTreeMap::new(),
    )
    .expect("the constraint is declared");
    let call = |name: &str| -> String {
        match name {
            "db.cdc.query" => format!("CALL db.cdc.query('{cur}') YIELD id RETURN count(id)"),
            "engram.constraints.check" => {
                "CALL engram.constraints.check() YIELD constraint RETURN count(constraint)".to_string()
            }
            other => panic!("`{other}` may read any property of the graph and has no call here: add one"),
        }
    };
    let whole_graph: Vec<&engram_proc::ProcedureSignature> =
        engram_proc::CATALOG.iter().filter(|p| p.properties == engram_proc::PropertyReads::WholeGraph).collect();
    assert!(!whole_graph.is_empty(), "the change feed: {whole_graph:?}");
    for export in engram_proc::CATALOG.iter().filter(|p| p.name.starts_with("engram.export.")) {
        assert_eq!(export.properties, engram_proc::PropertyReads::AsReturned, "{} reads as `RETURN n` reads", export.name);
    }
    for sig in whole_graph {
        let q = call(sig.name);
        for who in ["label", "type", "property"] {
            forbidden(&mut rig.as_(who), &q, &format!("`{}` may read any property", sig.display));
        }
        assert_ne!(ok(&mut whole, &q), int(0), "{q}: answered with nothing, which proves nothing");
    }
}

/// The bookmark the session's next autocommit statement ends on.
fn bookmark(s: &mut BoltServer) -> String {
    let mut b = msg(0x10, vec![Pack::Value(st("RETURN 1 AS one")), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    let r = replies(&s.feed(&b).expect("run"));
    match r.last() {
        Some((0x70, f)) => match f.first() {
            Some(Value::Map(m)) => match m.get("bookmark") {
                Some(Value::Str(b)) => b.clone(),
                other => panic!("no bookmark: {other:?}"),
            },
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

/// `engram.snapshot.run`'s statement gets every check a RUN of it gets (A6,
/// at the rebase): for a session held to a scope, each statement answers
/// through the call exactly as it answers run directly — the same rows, or
/// the same refusal. A denied property, a denied label, a procedure denied
/// EXECUTE, a column the session may not decrypt, a write it may not make.
#[test]
fn a_statement_run_through_snapshot_run_answers_as_it_would_run_directly() {
    let rig = Rig::new(
        vec![
            allow("reader", Action::Read, graph()),
            deny("hidden", Action::Read, property("ssn")),
            deny("hidden", Action::Read, label("Payroll")),
            deny("hidden", Action::Execute, procedure("db.labels")),
        ],
        &[("u", &["reader", "hidden"], &[])],
    );
    let mut s = rig.as_("u");
    let bm = bookmark(&mut s);
    assert!(bm.starts_with("eg3:"), "an authenticated session's point is sealed: {bm}");
    let statements = [
        "MATCH (n:Person) RETURN count(n) AS x",
        "MATCH (n) RETURN count(n) AS x",
        "MATCH (n:Person {name: 'ann'}) RETURN n.ssn AS x",
        "MATCH (n:Person) WHERE n.ssn = 1 RETURN count(n) AS x",
        "MATCH (n:Payroll) RETURN count(n) AS x",
        "CALL db.labels() YIELD label RETURN label AS x",
        "MATCH (e:Emp) RETURN e.salary AS x",
        "CREATE (:Person {name: 'zed'}) RETURN 1 AS x",
    ];
    let mut refused = 0;
    for q in statements {
        let direct = run(&mut s, q);
        let through = run(&mut s, &format!("CALL engram.snapshot.run('{bm}', \"{q}\") YIELD value RETURN value.x AS x"));
        match (&direct, &through) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "{q}"),
            (Err((a, _)), Err((b, why))) => {
                assert_eq!(a, b, "{q}: {why}");
                refused += 1;
            }
            _ => panic!("{q}: directly {direct:?}, through the call {through:?}"),
        }
    }
    assert!(refused >= 3, "the scope refused something both ways ({refused})");
    assert_eq!(ok(&mut s, "MATCH (n:Person {name: 'zed'}) RETURN count(n)"), int(0), "nothing was written");
}

/// What could not be checked before it runs is refused before it runs: a
/// statement that is neither a literal nor a parameter, one that runs
/// another; and a point is a bookmark this session was handed, never a
/// store timestamp or the clear form an unauthenticated session uses.
#[test]
fn snapshot_run_refuses_what_cannot_be_checked_before_it_runs() {
    let rig = Rig::new(vec![allow("reader", Action::Read, graph())], &[("u", &["reader"], &[])]);
    let mut s = rig.as_("u");
    let bm = bookmark(&mut s);
    forbidden(
        &mut s,
        &format!("WITH 'RETURN 1 AS x' AS q CALL engram.snapshot.run('{bm}', q) YIELD value RETURN value"),
        "literal or a parameter",
    );
    forbidden(
        &mut s,
        &format!("CALL engram.snapshot.run('{bm}', \"CALL engram.snapshot.run('x', 'RETURN 1 AS y') YIELD value RETURN value\") YIELD value RETURN value"),
        "may not itself run a statement",
    );
    let refused = |s: &mut BoltServer, point: &str, why: &str| match run(s, &format!("CALL engram.snapshot.run({point}, 'RETURN 1 AS x') YIELD value RETURN value")) {
        Err((code, m)) => {
            assert_eq!(code, "Neo.ClientError.Statement.SemanticError", "{point}: {m}");
            assert!(m.contains(why), "{point}: {m}");
        }
        Ok(r) => panic!("{point} was answered: {r:?}"),
    };
    refused(&mut s, "1", "never a store timestamp");
    refused(&mut s, "'eg:1'", "not issued by this server");
    let mut other = bm.clone();
    other.replace_range(bm.len() - 2.., if bm.ends_with("00") { "01" } else { "00" });
    refused(&mut s, &format!("'{other}'"), "not issued by this server");
    assert_eq!(
        ok(&mut s, &format!("CALL engram.snapshot.run('{bm}', 'MATCH (n:Person) RETURN count(n) AS x') YIELD value RETURN value.x")),
        int(2)
    );
}

/// A SHOW listing's tail reshapes the listing and reaches nothing of the
/// graph (the rev 275 review's blocker). Every judgement a statement gets —
/// the scope's rows, a procedure's EXECUTE and server scope, WRITE, the read
/// access mode, the nested-run check — treats a SHOW as the read-only listing
/// it is, so a tail that matched, called, wrote, nested a run or read the
/// graph through an expression would have run past all of them. Each is
/// refused as it is parsed, for a session held to a scope, one holding READ
/// only, and one in read access mode alike, and nothing is written or held.
#[test]
fn a_show_tail_reaches_nothing_past_the_listing() {
    let rig = Rig::new(
        vec![
            allow("reader", Action::Read, graph()),
            deny("hidden", Action::Read, label("Payroll")),
            allow("writer", Action::Write, graph()),
        ],
        &[("u", &["reader", "hidden"], &[]), ("r", &["reader"], &[]), ("w", &["reader", "writer"], &[])],
    );
    let ddl = engram_cypher::parse_any("CREATE INDEX person_name FOR (n:Person) ON (n.name)").expect("ddl");
    engram_graph::run_stmt(&rig.graph, &ddl, BTreeMap::new()).expect("index");
    let pins = rig.engine("CALL engram.snapshot.list() YIELD name RETURN count(name)");
    let checkpoints = rig.checkpoints.load(std::sync::atomic::Ordering::SeqCst);
    let syntax = |who: &str, s: &mut BoltServer, q: &str| match run(s, q) {
        Err((code, why)) => {
            assert_eq!(code, "Neo.ClientError.Statement.SyntaxError", "{who}: {q}: {why}");
            assert!(why.contains("SHOW tail"), "{who}: {q}: refused, but not by its reason: {why}");
        }
        Ok(rows) => panic!("{who}: {q} was answered: {rows:?}"),
    };
    for who in ["u", "r", "w"] {
        let mut s = rig.as_(who);
        let bm = bookmark(&mut s);
        let tails = [
            "MATCH (n:Payroll) RETURN n".to_string(),
            "CALL db.index.fulltext.queryNodes('docs', 'x') YIELD node RETURN node".to_string(),
            "CALL engram.stats.property('Payroll', 'name') YIELD rows RETURN rows".to_string(),
            "CALL engram.checkpoint() YIELD flushed RETURN flushed".to_string(),
            "CALL engram.snapshot.pin('p', 2000000000) YIELD bookmark RETURN bookmark".to_string(),
            "CALL engram.snapshot.list() YIELD name RETURN name".to_string(),
            "CALL engram.algo.result.drop({mutateKey: 'k'}) YIELD dropped RETURN dropped".to_string(),
            "CREATE (:X) RETURN 1 AS x".to_string(),
            format!("CALL engram.snapshot.run('{bm}', 'RETURN 1 AS x') YIELD value RETURN value"),
            "WITH count(*) AS c MATCH (n:Payroll) RETURN n".to_string(),
            "RETURN [(a:Payroll)-->(b) | b] AS x".to_string(),
            "RETURN EXISTS { MATCH (n:Payroll) } AS x".to_string(),
            "CALL engram.snapshot.release('p') YIELD released RETURN released".to_string(),
            "RETURN name LIMIT COUNT { MATCH (n:Payroll) }".to_string(),
            "UNWIND [(a:Payroll)-->(b) | b] AS x RETURN x".to_string(),
        ];
        for tail in &tails {
            syntax(who, &mut s, &format!("SHOW INDEXES YIELD name LIMIT 1 {tail}"));
        }
        // The nesting the review names: a SHOW whose tail would run a text,
        // itself run through a call.
        let nested = format!(
            "CALL engram.snapshot.run('{bm}', \"SHOW INDEXES YIELD name LIMIT 1 CALL engram.snapshot.run('{bm}', 'RETURN 1 AS x') YIELD value RETURN value\") YIELD value RETURN value"
        );
        // Refused for its tail: the inner text, not anything else on the way.
        match run(&mut s, &nested) {
            Err((code, why)) => {
                assert!(code.starts_with("Neo.ClientError."), "{who}: {code}: {why}");
                assert!(why.contains("SHOW tail"), "{who}: the nested run was refused, but not for its tail: {why}");
            }
            Ok(rows) => panic!("{who}: a tail's nested run was answered: {rows:?}"),
        }
        // A tail that only reshapes the listing answers, for each of them.
        assert_eq!(
            ok(&mut s, "SHOW INDEXES YIELD name, type WHERE type = 'RANGE' WITH collect(name) AS names RETURN size(names)"),
            int(1),
            "{who}"
        );
    }
    // In read access mode, a tail that would write is refused too.
    let mut w = rig.as_("w");
    let begin = replies(&w.feed(&msg(0x11, vec![map(&[("mode", st("r"))])])).expect("begin"));
    assert_eq!(begin[0].0, 0x70, "BEGIN in read mode");
    syntax("w (read mode)", &mut w, "SHOW INDEXES YIELD name LIMIT 1 CREATE (:X) RETURN 1 AS x");
    assert_eq!(rig.engine("MATCH (x:X) RETURN count(x)"), int(0), "nothing was written");
    assert_eq!(rig.engine("CALL engram.snapshot.list() YIELD name RETURN count(name)"), pins, "nothing was pinned");
    assert_eq!(
        rig.checkpoints.load(std::sync::atomic::Ordering::SeqCst),
        checkpoints,
        "no checkpoint was taken"
    );
}

/// A point-in-time transaction reads under the live column catalogue (the rev
/// 275 review's major 11): a property encrypted after `BEGIN {engram.asOf}`
/// is withheld from the transaction's next statement, as from any.
#[test]
fn a_property_encrypted_during_an_as_of_transaction_is_withheld_from_its_next_statement() {
    let rig = Rig::new(vec![allow("reader", Action::Read, graph())], &[("u", &["reader"], &[])]);
    rig.engine("CREATE (:Person {name: 'pat', ssn: 77})");
    let mut s = rig.as_("u");
    let bm = bookmark(&mut s);
    let meta = Value::Map([("engram.asOf".to_string(), st(&bm))].into_iter().collect());
    let b = replies(&s.feed(&msg(0x11, vec![map(&[("tx_metadata", meta)])])).expect("begin"));
    assert_eq!(b[0].0, 0x70, "BEGIN asOf: {b:?}");
    let q = "MATCH (p:Person {name: 'pat'}) RETURN p.ssn";
    assert_eq!(ok(&mut s, q), int(77), "before the encryption");
    let store = rig.graph.shared_store();
    let ring = Arc::clone(store.at_rest().expect("at rest").ring());
    let k = ring.create_column_key(REALM, 1).expect("column key");
    let mut cat = rig.graph.column_catalog();
    cat.columns.insert(
        "ssn".into(),
        ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: false, state: ColumnPhase::Active },
    );
    rig.graph.set_columns(cat).expect("encrypt ssn");
    let (code, m) = run(&mut s, q).expect_err("read in the clear after its encryption");
    assert_eq!(code, "Neo.ClientError.Security.Forbidden", "{m}");
    assert!(m.contains("ssn") && m.contains("holds no DECRYPT on"), "refused for another reason: {m}");
}

/// `engram.algo.result.list` lists only what `engram.algo.result.stream`
/// would serve the session asking (the posture review's F063). A result is
/// cached for the graph, and the listing named every one — its key, its
/// algorithm, its size — to a session the stream withholds it from, as
/// computed from a property its role may not read.
#[test]
fn a_result_listing_names_no_result_the_session_could_not_stream() {
    let rig = Rig::new(
        vec![
            allow("r", Action::Read, graph()),
            allow("r", Action::Write, graph()),
            deny("d", Action::Read, property("ssn")),
        ],
        &[("u", &["r", "d"], &[]), ("v", &["r"], &[])],
    );
    let mut v = rig.as_("v");
    ok(&mut v, "MATCH ()-[r]->() SET r.ssn = 3.0");
    // One weighted by the denied property, one built from rows by a statement
    // that could read it, and one computed from nothing the deny covers.
    ok(&mut v, "CALL engram.algo.pageRank.mutate({relationshipWeightProperty: 'ssn', mutateKey: 'by_ssn'}) YIELD nodeCount RETURN nodeCount");
    ok(
        &mut v,
        "MATCH (a:Person)-[:KNOWS]->(b:Person) \
         WITH collect({source: id(a), target: id(b), weight: 1.0}) AS edges \
         CALL engram.algo.project({name: 'rows', nodeLabels: ['Person'], edges: edges}) YIELD projection \
         CALL engram.algo.pageRank.mutate({projection: projection, mutateKey: 'from_rows'}) YIELD nodeCount \
         RETURN nodeCount",
    );
    ok(&mut v, "CALL engram.algo.pageRank.mutate({mutateKey: 'open'}) YIELD nodeCount RETURN nodeCount");
    let listed = |s: &mut BoltServer| -> Vec<Value> {
        ok(s, "CALL engram.algo.result.list() YIELD mutateKey RETURN mutateKey ORDER BY mutateKey")
            .into_iter()
            .map(|r| r[0].clone())
            .collect()
    };
    // The role that may read everything is listed every result, and served
    // each.
    assert_eq!(listed(&mut v), vec![st("by_ssn"), st("from_rows"), st("open")]);
    for key in ["by_ssn", "from_rows", "open"] {
        ok(&mut v, &format!("CALL engram.algo.result.stream({{mutateKey: '{key}'}}) YIELD value RETURN count(value)"));
    }
    // The role denied `ssn` is listed only the one it is served.
    let mut u = rig.as_("u");
    assert_eq!(listed(&mut u), vec![st("open")], "the listing names a result the stream refuses");
    ok(&mut u, "CALL engram.algo.result.stream({mutateKey: 'open'}) YIELD value RETURN count(value)");
    // And streamed none of the others: each is answered as a key nothing was
    // ever cached under, so a guessed key is not confirmed to hold a result
    // (`a_withheld_cached_result_is_answered_as_a_missing_one` in
    // engram-graph).
    let stream = |key: &str| format!("CALL engram.algo.result.stream({{mutateKey: '{key}'}}) YIELD value RETURN count(value)");
    let (code, missing) = run(&mut u, &stream("never_cached")).expect_err("a key nothing was cached under");
    for key in ["by_ssn", "from_rows"] {
        assert_eq!(
            run(&mut u, &stream(key)),
            Err((code.clone(), missing.replace("never_cached", key))),
            "{key}: a result the session is not served is answered as one never cached"
        );
    }
}

// A HOP DRIVEN FROM ITS RELATIONSHIPS

/// A hop whose ends carry no label in the pattern is driven from the
/// relationships of its type where they are the smallest population (ledger
/// L-2283). A principal who may read only some labels or types is answered
/// what the walk of the nodes answers it: the rows whose host, far end and
/// relationship it may all read, and neither a row nor a refusal for a
/// relationship between nodes it may not.
///
/// The scope is a condition on each element the pattern binds, not a label
/// in the pattern, so the relationships still drive a restricted principal's
/// statement. Two scopes are driven otherwise, each by something smaller: a
/// type denied by name is a condition that is constant, so nothing is
/// walked; and a principal who may read one small label has that label's
/// members walked, fewer than sixteen times the relationships. Each answer
/// is held to the same rig with the choice switched off, which walks the
/// nodes, and to what the audit trail records of it.
#[test]
fn a_hop_driven_from_its_relationships_tells_a_restricted_principal_nothing_it_may_not_read() {
    const DROVE: &str = "interp.a hop was driven from its relationships: they are the smallest population";
    let hop = "MATCH (h)-[r:MOORS_AT]->(t {name: 'pay'}) RETURN h.name, type(r), t.name";
    let paid = vec![vec![st("ann"), st("MOORS_AT"), st("pay")]];
    let none: Vec<Vec<Value>> = Vec::new();
    type Grants = fn() -> Vec<Grant>;
    // (what, the grants, the rows it is answered, whether the relationships drive it)
    let cases: [(&str, Grants, &Vec<Vec<Value>>, u64); 8] = [
        ("the whole graph", || vec![allow("r", Action::Read, graph())], &paid, 1),
        (
            "its two labels and its type, by name",
            || {
                vec![
                    allow("r", Action::Read, label("Person")),
                    allow("r", Action::Read, label("Payroll")),
                    allow("r", Action::Read, reltype("MOORS_AT")),
                ]
            },
            &paid,
            1,
        ),
        (
            "the far end's label denied",
            || vec![allow("r", Action::Read, graph()), deny("d", Action::Read, label("Payroll"))],
            &none,
            1,
        ),
        (
            "the host's label denied",
            || vec![allow("r", Action::Read, graph()), deny("d", Action::Read, label("Person"))],
            &none,
            1,
        ),
        (
            "the type denied",
            || vec![allow("r", Action::Read, graph()), deny("d", Action::Read, reltype("MOORS_AT"))],
            &none,
            0,
        ),
        (
            "the far end's label not granted",
            || vec![allow("r", Action::Read, label("Person")), allow("r", Action::Read, reltype("MOORS_AT"))],
            &none,
            1,
        ),
        (
            "the host's label not granted",
            || vec![allow("r", Action::Read, label("Payroll")), allow("r", Action::Read, reltype("MOORS_AT"))],
            &none,
            0,
        ),
        (
            "another type granted, not this one",
            || {
                vec![
                    allow("r", Action::Read, label("Person")),
                    allow("r", Action::Read, label("Payroll")),
                    allow("r", Action::Read, reltype("KNOWS")),
                ]
            },
            &none,
            1,
        ),
    ];
    let mut driven_otherwise = Vec::new();
    for (what, grants, want, drove) in cases {
        let rig = |driven: bool| {
            let rig = Rig::new(grants(), &[("u", &["r", "d"], &[])]);
            // Sixty more people: the one relationship of the type is then
            // under a sixteenth of the nodes, whichever of them a scope
            // leaves in sight.
            rig.engine("UNWIND range(1, 60) AS i CREATE (:Person {name: 'p' + toString(i)})");
            rig.graph.set_hop_from_relationships(driven);
            rig
        };
        let (subject, oracle) = (rig(true), rig(false));
        let (got, c) = engram_observe::with_counters(|| run(&mut subject.as_("u"), hop));
        let got = got.unwrap_or_else(|(code, m)| panic!("{what}: a refusal: {code}: {m}"));
        assert_eq!(&got, want, "{what}");
        if c.get(DROVE).copied().unwrap_or(0) != drove {
            driven_otherwise.push((what, c.get(DROVE).copied().unwrap_or(0)));
        }
        let (walked, oc) = engram_observe::with_counters(|| run(&mut oracle.as_("u"), hop));
        assert_eq!(walked, Ok(got), "{what}: the walk of the nodes answers otherwise");
        assert_eq!(oc.get(DROVE).copied().unwrap_or(0), 0, "{what}: {oc:#?}");
        assert_eq!(subject.denials(), oracle.denials(), "{what}: the trail records one arm's statement otherwise");
    }
    assert!(driven_otherwise.is_empty(), "driven otherwise than the table says: {driven_otherwise:?}");
}

/// Ledger L-2348: an imported identity is what other statements find a node
/// by (platform code authorizes reads and writes by `WHERE elementId(n) =
/// $id`), so setting one is the graph's own realm administrator's alone
/// (`tenant_admin:<realm>`; the server's roles hold no tenant data): a tenant
/// writer is refused `engram.identity.adopt`, the realm's administrator runs
/// it, and the node then goes out on the wire under its identity and is found
/// by it.
#[test]
fn an_identity_adopt_is_the_realm_administrators() {
    let rig = Rig::new(
        vec![allow("tenant", Action::Read, graph()), allow("tenant", Action::Write, graph())],
        &[("tenant", &["tenant"], &[]), ("operator", &["tenant_admin:1", "tenant"], &[])],
    );
    let adopt = "MATCH (n:Person {name: 'ann'}) CALL engram.identity.adopt(n, '4:neo:1') YIELD node RETURN n.name";
    let mut tenant = rig.as_("tenant");
    forbidden(&mut tenant, adopt, "tenant_admin:1");
    assert!(
        ok(&mut tenant, "MATCH (n) WHERE elementId(n) = '4:neo:1' RETURN n").is_empty(),
        "a refused adopt set nothing"
    );
    // The realm's administrator, logged on to the graph, as a migration's
    // loader does.
    let mut operator = rig.as_in("operator");
    assert_eq!(ok(&mut operator, adopt), vec![vec![st("ann")]]);
    // Found by it, and answered by elementId().
    assert_eq!(
        ok(&mut tenant, "MATCH (n) WHERE elementId(n) = '4:neo:1' RETURN elementId(n) AS e"),
        vec![vec![st("4:neo:1")]]
    );
    // A Bolt node carries it as its element_id (the record's raw bytes; the
    // decoder here keeps no element id).
    let mut b = msg(0x10, vec![Pack::Value(st("MATCH (n:Person {name: 'ann'}) RETURN n")), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    let raw = tenant.feed(&b).expect("run");
    assert!(
        raw.windows(b"4:neo:1".len()).any(|w| w == b"4:neo:1"),
        "the node's element_id on the wire is its imported identity"
    );
}
