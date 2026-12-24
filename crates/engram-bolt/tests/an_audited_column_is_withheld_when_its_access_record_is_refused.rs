//! `AUDIT READS` (remediation plan M30): an audited column's values go to
//! the client only with their access record. A record the trail takes holds
//! the reply until it is durable — the adapter waits on its ticket — and one
//! the trail refuses withholds the rows: the statement fails with
//! `AuditUnavailable` in their place, and not one value is sent.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use engram_audit::AuditEvent;
use engram_authz::{
    Action, AuthError, AuthMethod, Authenticator, Credentials, Effect, Grant, LoginThrottle, PolicySnapshot,
    Principal, PrincipalParts, Resource, ThrottleConfig,
};
use engram_bolt::{
    AuditRefused, AuditSink, AuditTicket, BookmarkKey, BoltServer, Decoder, GraphResolver, Pack, ResolveError,
    SessionSecurity,
};
use engram_crypto::column::Mode;
use engram_crypto::{Dek, DeterministicKeyRng, KeyEpoch, KeyId, KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable};
use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const REALM: Realm = Realm(1);
const NS: Namespace = Namespace(1);

/// `u`, password `pw`, holding role `r`.
struct One;

impl Authenticator for One {
    fn accepts(&self, c: &Credentials<'_>) -> bool {
        matches!(c, Credentials::Basic { .. })
    }
    fn authenticate(&self, c: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
        match *c {
            Credentials::Basic { principal: "u", password: "pw" } => Ok(Principal::new(PrincipalParts {
                subject: "u".into(),
                issuer: "local".into(),
                realms: [REALM].into_iter().collect(),
                roles: ["r".to_string()].into_iter().collect(),
                authenticated_at_ms: now_ms,
                method: Some(AuthMethod::Local),
                ..PrincipalParts::default()
            })),
            _ => Err(AuthError::Unauthenticated),
        }
    }
}

/// Takes every record — every data-access record refused while `refusing` —
/// and says it is available throughout: the refusal is the one that comes
/// after the statement boundary found the trail taking records.
#[derive(Default)]
struct Trail {
    refusing: AtomicBool,
    taken: Mutex<Vec<AuditEvent>>,
}

impl AuditSink for Trail {
    fn record(&self, _: u64, _: Realm, _: Option<&Principal>, e: AuditEvent) -> Result<Option<AuditTicket>, AuditRefused> {
        if matches!(e, AuditEvent::DataAccess { .. }) && self.refusing.load(Ordering::Relaxed) {
            return Err(AuditRefused);
        }
        self.taken.lock().expect("lock").push(e);
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = tx.send(Ok(1));
        Ok(Some(rx))
    }
}

/// A graph whose `salary` is an encrypted column with `AUDIT READS`, and a
/// session of `u`, who may read the graph and decrypt the column.
fn rig() -> (Arc<Trail>, BoltServer) {
    let rng = Arc::new(DeterministicKeyRng::from_seed(30));
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [3; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng.clone(),
        KeyRingConfig::default(),
    ));
    ring.provision(REALM, 1).expect("tenant key");
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let graph = Arc::new(Graph::new(store, REALM, NS));
    let mut cat = ColumnCatalog::default();
    let k = ring.create_column_key(REALM, 1).expect("column key");
    cat.columns.insert(
        "salary".to_string(),
        ColumnDef { mode: Mode::Randomized, keys: vec![k], audit_reads: true, state: ColumnPhase::Active },
    );
    graph.set_columns(cat).expect("columns");
    let all = ColumnGrants {
        decrypt: ["salary".to_string()].into_iter().collect(),
        search: BTreeSet::new(),
    };
    let seed = parse_statement("CREATE (:Emp {name: 'eve', salary: 100})").expect("seed parses");
    graph
        .with_columns(&all, || engram_graph::run_query(&graph, &seed, BTreeMap::new()))
        .expect("keys")
        .0
        .expect("seeded");

    let mut snap = PolicySnapshot::new();
    snap.declare_role("r", None).expect("role");
    for (action, resource) in [
        (Action::Read, Resource::Namespace(REALM, NS)),
        (Action::Decrypt, Resource::Property { realm: REALM, ns: NS, property: "salary".into() }),
    ] {
        snap.grant(Grant::new("r", Effect::Allow, action, resource).expect("grant")).expect("granted");
    }
    let policy = Arc::new(snap);
    let trail = Arc::new(Trail::default());
    let dek = Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)), &*rng).expect("key");
    let security = Arc::new(SessionSecurity {
        authenticator: Arc::new(One),
        policy: Arc::new(move || Arc::clone(&policy)),
        clock: Arc::new(|| 1_000_000),
        throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
        audit: Arc::clone(&trail) as Arc<dyn AuditSink>,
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

    let g = Arc::clone(&graph);
    let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
        if (r, n) == (REALM, NS) { Ok(Arc::clone(&g)) } else { Err(ResolveError::NotServed) }
    });
    let mut s = BoltServer::routed(resolver, graph);
    s.set_security(security);
    s.set_peer_addr("10.0.0.7".into());
    s.feed(&V54).expect("handshake");
    assert_eq!(replies(&s.feed(&msg(0x01, vec![map(&[])])).expect("hello"))[0].0, 0x70, "HELLO");
    let r = replies(
        &s.feed(&msg(0x6A, vec![map(&[("scheme", st("basic")), ("principal", st("u")), ("credentials", st("pw"))])]))
            .expect("logon"),
    );
    assert_eq!(r[0].0, 0x70, "u logs on: {r:?}");
    let _ = s.take_audit_tickets();
    (trail, s)
}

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

fn code(fields: &[Value]) -> String {
    match fields.first() {
        Some(Value::Map(m)) => match m.get("code") {
            Some(Value::Str(c)) => c.clone(),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

/// RUN and PULL `q`, pipelined as a driver sends them: every reply.
fn run(s: &mut BoltServer, q: &str) -> Vec<(u8, Vec<Value>)> {
    let mut b = msg(0x10, vec![Pack::Value(st(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    replies(&s.feed(&b).expect("run"))
}

const READ: &str = "MATCH (n:Emp) RETURN n.salary";

#[test]
fn an_audited_column_is_withheld_when_its_access_record_is_refused() {
    // Taken: the rows are answered, their record made, and the reply waits
    // on it.
    let (trail, mut s) = rig();
    let r = run(&mut s, READ);
    assert_eq!(r[0].0, 0x70, "{r:?}");
    assert_eq!(r[1], (0x71, vec![Value::List(vec![Value::Int(100)].into())]), "{r:?}");
    assert!(
        trail.taken.lock().expect("lock").iter().any(|e| matches!(e, AuditEvent::DataAccess { rows: 1, .. })),
        "the audited read is on the record"
    );
    assert!(!s.take_audit_tickets().is_empty(), "and the rows wait on it");

    // Refused: not one value leaves, and the statement fails as the trail's
    // unavailability, which a driver retries.
    let (trail, mut s) = rig();
    trail.refusing.store(true, Ordering::Relaxed);
    let r = run(&mut s, READ);
    assert!(
        r.iter().all(|(tag, _)| *tag != 0x71),
        "an audited column was streamed though its access record was refused: {r:?}"
    );
    assert_eq!(r[0].0, 0x7F, "the statement fails: {r:?}");
    assert_eq!(code(&r[0].1), engram_bolt::AUDIT_UNAVAILABLE, "{r:?}");
    assert_eq!(r[1].0, 0x7E, "and its PULL is ignored: {r:?}");
}

/// The same holds for an audited column read through a point in time (A6, at
/// the rebase): through `engram.snapshot.run`'s statement, and inside a
/// `BEGIN {engram.asOf}` transaction. The rows are on the record, or withheld.
#[test]
fn an_audited_column_read_through_a_point_in_time_needs_its_record_too() {
    let bookmark = |s: &mut BoltServer| -> String {
        let r = run(s, "RETURN 1 AS one");
        match r.last().and_then(|(t, f)| (*t == 0x70).then_some(f)).and_then(|f| f.first()) {
            Some(Value::Map(m)) => match m.get("bookmark") {
                Some(Value::Str(b)) => b.clone(),
                other => panic!("no bookmark: {other:?}"),
            },
            other => panic!("{other:?}"),
        }
    };
    for through in ["snapshot.run", "BEGIN asOf"] {
        for refusing in [false, true] {
            let (trail, mut s) = rig();
            let bm = bookmark(&mut s);
            trail.refusing.store(refusing, Ordering::Relaxed);
            let r = if through == "snapshot.run" {
                run(
                    &mut s,
                    &format!("CALL engram.snapshot.run('{bm}', 'MATCH (n:Emp) RETURN n.salary AS s') YIELD value RETURN value.s"),
                )
            } else {
                let meta = Value::Map([("engram.asOf".to_string(), st(&bm))].into_iter().collect());
                let b = replies(&s.feed(&msg(0x11, vec![map(&[("tx_metadata", meta)])])).expect("begin"));
                assert_eq!(b[0].0, 0x70, "{through}: {b:?}");
                run(&mut s, READ)
            };
            if refusing {
                assert!(r.iter().all(|(tag, _)| *tag != 0x71), "{through}: streamed though its record was refused: {r:?}");
                assert_eq!(code(&r[0].1), engram_bolt::AUDIT_UNAVAILABLE, "{through}: {r:?}");
            } else {
                assert_eq!(r[1], (0x71, vec![Value::List(vec![Value::Int(100)].into())]), "{through}: {r:?}");
                assert!(
                    trail.taken.lock().expect("lock").iter().any(|e| matches!(e, AuditEvent::DataAccess { rows: 1, .. })),
                    "{through}: the audited read is on the record"
                );
            }
        }
    }
}

/// A statement of a transaction that has written nothing reads its snapshot
/// (L-1088): one during which another commit lands is answered again from the
/// view at the snapshot, and its first answer dropped. What the dropped
/// answer decrypted is dropped with it: its record counted the values the
/// statement returned and those of the answer never sent, one salary twice.
#[test]
fn a_statement_answered_again_at_its_snapshot_records_only_the_values_it_returned() {
    let (trail, mut s) = rig();
    let docs = parse_statement("UNWIND range(1, 40) AS v CREATE (:Doc {v: v})").expect("parses");
    engram_graph::run_query(s.graph(), &docs, BTreeMap::new()).expect("documents");
    let b = replies(&s.feed(&msg(0x11, vec![map(&[])])).expect("begin"));
    assert_eq!(b[0].0, 0x70, "BEGIN: {b:?}");
    trail.taken.lock().expect("lock").clear();
    // Another commit to the graph, landing where the statement builds the
    // documents' column, before it reads the salary.
    let landed = Arc::new(AtomicBool::new(false));
    {
        let landed = Arc::clone(&landed);
        engram_graph::set_index_build_race_hook_for_test(Some(Box::new(move |g: &Graph| {
            let more = parse_statement("CREATE (:Doc {v: 41})").expect("parses");
            std::thread::scope(|sc| {
                sc.spawn(|| engram_graph::run_query(g, &more, BTreeMap::new()).expect("another commit"))
                    .join()
                    .expect("the other commit");
            });
            landed.store(true, Ordering::SeqCst);
        })));
    }
    let r = run(&mut s, "MATCH (d:Doc) WHERE d.v > 0 WITH count(d) AS c MATCH (n:Emp) RETURN c, n.salary AS s");
    engram_graph::set_index_build_race_hook_for_test(None);
    assert!(landed.load(Ordering::SeqCst), "the commit did not land within the statement, so this proves nothing");
    assert_eq!(r[1], (0x71, vec![Value::List(vec![Value::Int(40), Value::Int(100)].into())]), "{r:?}");
    let records: Vec<u64> = trail
        .taken
        .lock()
        .expect("lock")
        .iter()
        .filter_map(|e| match e {
            AuditEvent::DataAccess { rows, .. } => Some(*rows),
            _ => None,
        })
        .collect();
    assert_eq!(records, vec![1], "the access record counts the one salary the statement returned");
    let rolled = replies(&s.feed(&msg(0x13, vec![map(&[])])).expect("rollback"));
    assert_eq!(rolled[0].0, 0x70, "ROLLBACK: {rolled:?}");
}
