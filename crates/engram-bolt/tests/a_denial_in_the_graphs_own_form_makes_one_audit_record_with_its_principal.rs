//! A DENIAL IN THE GRAPH'S OWN FORM MAKES ONE AUDIT RECORD, WITH ITS
//! PRINCIPAL (ledger L-2650).
//!
//! The graph raises a denial as its own error, `GraphError::Forbidden`: the
//! write choke point's, the schema scope's, a write to a shredded property's.
//! `RunError::from` lifts it out as the statement's denial, which the server
//! answers `Neo.ClientError.Security.Forbidden` and puts on the audit trail
//! with the principal. A road that wrapped it, `map_err(RunError::Graph)`,
//! would have handed the server a graph's error instead: answered
//! `ExecutionFailed`, and on no record. The statement's end now answers every
//! error lifted (`Entered::answered`, whose unit test holds a wrapped
//! denial's lift), so what reaches the server is this form whichever road it
//! came up. No road is known to wrap one today: each raiser is reached
//! through `?`.
//!
//! Held here over Bolt with the write choke point's denial: a principal that
//! may write the graph but not nodes labelled `Payroll` sets a property of
//! one. Each such statement, three in a row, is answered `Forbidden`, writes
//! nothing, and makes exactly one denial record, naming the principal, which
//! repeats by its actor: as the denial the server makes itself before a
//! statement runs, a schema change the principal holds no right to, does.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use engram_audit::AuditEvent;
use engram_authz::{
    Action, ChainAuthenticator, Effect, Grant, LocalAccount, LocalAuthenticator, Lockout, LoginThrottle,
    PolicySnapshot, Principal, Resource, ThrottleConfig, hash_password,
};
use engram_bolt::{
    AuditRefused, AuditSink, AuditTicket, BookmarkKey, BoltServer, Charge, Decoder, GraphResolver, Pack, Repeats,
    ResolveError, SessionSecurity,
};
use engram_crypto::{Dek, DeterministicKeyRng, KeyEpoch, KeyId};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const FORBIDDEN: &str = "Neo.ClientError.Security.Forbidden";

/// The write the choke point denies: a property of a `Payroll` node.
const PAYROLL_WRITE: &str = "MATCH (n:Payroll) SET n.age = 30";

/// The denial the server makes before the statement runs: a schema change.
const SCHEMA_WRITE: &str = "CREATE INDEX payroll_age FOR (n:Payroll) ON (n.age)";

/// Counted where the write choke point refuses a write.
const CHOKE_POINT: &str = "access.writes refused";

/// One record as the trail took it: whose, what, and how it repeats.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Taken {
    actor: Option<String>,
    denied: Option<(String, String)>,
    repeats: &'static str,
}

/// Every record a session made, in order.
#[derive(Default)]
struct Recorded(Mutex<Vec<Taken>>);

impl Recorded {
    fn take(&self, actor: Option<&Principal>, e: &AuditEvent, repeats: &'static str) {
        let denied = match e {
            AuditEvent::Denied { action, resource, .. } => Some((action.clone(), resource.0.clone())),
            _ => None,
        };
        self.0.lock().expect("lock").push(Taken {
            actor: actor.map(|p| p.subject().to_string()),
            denied,
            repeats,
        });
    }

    /// The denial records taken since `from`.
    fn denials_since(&self, from: usize) -> Vec<Taken> {
        self.0.lock().expect("lock")[from..].iter().filter(|t| t.denied.is_some()).cloned().collect()
    }

    fn len(&self) -> usize {
        self.0.lock().expect("lock").len()
    }
}

impl AuditSink for Recorded {
    fn record(&self, _: u64, _: Realm, actor: Option<&Principal>, e: AuditEvent) -> Result<Option<AuditTicket>, AuditRefused> {
        self.take(actor, &e, "uncharged");
        Ok(None)
    }

    fn record_charged(
        &self,
        _: u64,
        _: Realm,
        actor: Option<&Principal>,
        charge: Charge<'_>,
        e: AuditEvent,
    ) -> Result<Option<AuditTicket>, AuditRefused> {
        let repeats = match charge.repeats {
            Repeats::Never => "never",
            Repeats::BySource(_) => "by source",
            Repeats::ByActor => "by actor",
        };
        self.take(actor, &e, repeats);
        Ok(None)
    }
}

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

/// `(tag, first field as a map)` per reply message.
fn replies(bytes: &[u8]) -> Vec<(u8, BTreeMap<String, Value>)> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
        at += 2;
        if size == 0 {
            if let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() {
                let m = match fields.into_iter().next().map(|f| f.into_value()) {
                    Some(Ok(Value::Map(m))) => m,
                    _ => BTreeMap::new(),
                };
                out.push((tag, m));
            }
            payload.clear();
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

/// The failure code and message a RUN was answered with, `None` for a
/// success, and the trace counters it moved; a failed session is reset.
fn answer(s: &mut BoltServer, q: &str) -> (Option<(String, String)>, BTreeMap<String, u64>) {
    let mut b = msg(0x10, vec![Pack::Value(Value::Str(q.into())), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    let (r, trace) = engram_observe::with_trace(|| replies(&s.feed(&b).expect("run")));
    let failed = match r.first() {
        Some((0x7F, m)) => match (m.get("code"), m.get("message")) {
            (Some(Value::Str(c)), Some(Value::Str(why))) => Some((c.clone(), why.clone())),
            other => panic!("a failure with no code or message: {other:?}"),
        },
        Some((0x70, _)) => None,
        other => panic!("RUN was answered {other:?}"),
    };
    if failed.is_some() {
        assert_eq!(replies(&s.feed(&msg(0x0F, vec![])).expect("reset")).last().map(|r| r.0), Some(0x70));
    }
    (failed, trace.counters().clone())
}

fn grant(role: &str, effect: Effect, action: Action, resource: Resource) -> Grant {
    Grant::new(role, effect, action, resource).expect("the model takes it")
}

/// Alice, logged on: she may read and write the graph, but not write nodes
/// labelled `Payroll`, nor change the schema. The graph holds one `Payroll`
/// whose `age` is 1.
fn alice(audit: &Arc<Recorded>) -> (BoltServer, Arc<Graph>) {
    let rng = DeterministicKeyRng::from_seed(2650);
    let local = LocalAuthenticator::with_kdf(
        vec![LocalAccount {
            subject: "alice".into(),
            verifier: hash_password("pw", &rng, (64, 1, 1)).expect("hash"),
            realms: [Realm(1)].into_iter().collect(),
            roles: ["writer".to_string(), "no_payroll".to_string()].into_iter().collect(),
            disabled: false,
        }],
        Lockout::default(),
        &rng,
        (64, 1, 1),
    );
    let mut snap = PolicySnapshot::new();
    snap.declare_role("writer", None).expect("role");
    snap.declare_role("no_payroll", None).expect("role");
    let graph_of = Resource::Namespace(Realm(1), Namespace(1));
    let payroll = Resource::Label { realm: Realm(1), ns: Namespace(1), label: "Payroll".into() };
    for gr in [
        grant("writer", Effect::Allow, Action::Read, Resource::Realm(Realm(1))),
        grant("writer", Effect::Allow, Action::Write, graph_of),
        grant("no_payroll", Effect::Deny, Action::Write, payroll),
    ] {
        snap.grant(gr).expect("grant");
    }
    let snap = Arc::new(snap);
    let dek = Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)), &rng).expect("key");
    let clock = Arc::new(AtomicU64::new(1_000_000));
    let c = Arc::clone(&clock);
    let security = Arc::new(SessionSecurity {
        authenticator: Arc::new(ChainAuthenticator::new().with(Arc::new(local))),
        policy: Arc::new(move || Arc::clone(&snap)),
        clock: Arc::new(move || c.load(Ordering::Relaxed)),
        throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
        audit: Arc::clone(audit) as Arc<dyn AuditSink>,
        bookmarks: Arc::new(BookmarkKey::new(&dek)),
        max_token_lifetime_ms: None,
        default_namespace: Namespace(1),
        admin: None,
        admin_step_up: true,
        prepare: None,
        keys_unavailable: None,
        limits: None,
        certificate_revoked: None,
    });
    let graph = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    run_stmt(&graph, &parse_any("CREATE (:Payroll {age: 1})").expect("parses"), BTreeMap::new()).expect("a payroll");
    let g = Arc::clone(&graph);
    let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
        if (r, n) == (Realm(1), Namespace(1)) { Ok(Arc::clone(&g)) } else { Err(ResolveError::NotServed) }
    });
    let mut s = BoltServer::routed(resolver, Arc::clone(&graph));
    s.set_security(security);
    s.set_peer_addr("10.0.0.50".into());
    s.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
    assert_eq!(replies(&s.feed(&msg(0x01, vec![map(&[])])).expect("hello"))[0].0, 0x70);
    let logon = msg(
        0x6A,
        vec![map(&[
            ("scheme", Value::Str("basic".into())),
            ("principal", Value::Str("alice".into())),
            ("credentials", Value::Str("pw".into())),
        ])],
    );
    assert_eq!(replies(&s.feed(&logon).expect("logon"))[0].0, 0x70, "alice logs on");
    (s, graph)
}

fn payroll_age(g: &Graph) -> Vec<Vec<Value>> {
    run_stmt(g, &parse_any("MATCH (n:Payroll) RETURN n.age AS age").expect("parses"), BTreeMap::new())
        .expect("a read")
        .rows
}

/// A DENIAL IN THE GRAPH'S OWN FORM MAKES EXACTLY ONE AUDIT RECORD, WITH ITS
/// PRINCIPAL, AND ITS CLIENT IS TOLD `Forbidden`. Three in a row: each one
/// record, as the denial the server makes itself is, repeating by its actor.
#[test]
fn a_denial_in_the_graphs_own_form_makes_exactly_one_audit_record_with_its_principal() {
    let audit = Arc::new(Recorded::default());
    let (mut s, graph) = alice(&audit);
    let mine = |action: &str| Taken {
        actor: Some("alice".to_string()),
        denied: Some((action.to_string(), "1/1".to_string())),
        repeats: "by actor",
    };
    for i in 0..3 {
        let from = audit.len();
        let (failed, counters) = answer(&mut s, PAYROLL_WRITE);
        let (code, message) = failed.unwrap_or_else(|| panic!("denial {i}: a Payroll write was answered"));
        assert_eq!(code, FORBIDDEN, "denial {i}: a denial in the graph's own form was answered {code}: {message}");
        assert!(message.contains("Payroll"), "denial {i}: the denial does not name what it refused: {message}");
        assert!(
            counters.get(CHOKE_POINT).copied().unwrap_or(0) >= 1,
            "the fixture, denial {i}: the write choke point did not refuse it, so this holds nothing of the \
             graph's form: {counters:?}"
        );
        assert_eq!(
            audit.denials_since(from),
            vec![mine("WRITE")],
            "denial {i}: not exactly one denial record, with alice, repeating by its actor"
        );
    }
    assert_eq!(payroll_age(&graph), vec![vec![Value::Int(1)]], "a denied write was written");
    // The denial the server makes itself, before the statement runs: the
    // same one record, the same actor, the same repeats.
    let from = audit.len();
    let (failed, counters) = answer(&mut s, SCHEMA_WRITE);
    let (code, message) = failed.expect("a schema change alice holds no right to was answered");
    assert_eq!(code, FORBIDDEN, "the server's own denial was answered {code}: {message}");
    assert_eq!(counters.get(CHOKE_POINT).copied().unwrap_or(0), 0, "the schema change reached the choke point");
    assert_eq!(
        audit.denials_since(from),
        vec![mine("SCHEMA")],
        "the server's own denial is not one record, with alice, repeating by its actor"
    );
}

/// A DENIAL IN THE SECOND BATCH ENDS THE STATEMENT, WITH ONE RECORD. A
/// `CALL { .. } IN TRANSACTIONS ON ERROR CONTINUE` that went on past it could
/// try a thousand nodes and read off which are refused, a record for each or
/// one for all. The first batch stands, the denied node is as it was, and no
/// batch is begun after it.
#[test]
fn a_denial_in_a_second_batch_ends_the_statement_with_one_record() {
    for mode in ["CONTINUE", "BREAK"] {
        let audit = Arc::new(Recorded::default());
        let (mut s, graph) = alice(&audit);
        for q in ["MATCH (p:Payroll) SET p.k = 2", "CREATE (:Clerk {k: 1, age: 1}), (:Clerk {k: 3, age: 1})"] {
            run_stmt(&graph, &parse_any(q).expect("parses"), BTreeMap::new()).expect("the fixture");
        }
        let from = audit.len();
        let (failed, _) = answer(
            &mut s,
            &format!(
                "UNWIND [1, 2, 3] AS i CALL {{ WITH i MATCH (n) WHERE n.k = i SET n.age = 30 }} IN TRANSACTIONS OF 1 ROW \
                 ON ERROR {mode} REPORT STATUS AS s RETURN i, s.committed AS c, s.errorMessage AS m"
            ),
        );
        let (code, message) = failed.unwrap_or_else(|| panic!("{mode} went on past a denial"));
        assert_eq!(code, FORBIDDEN, "{mode}: a denial in a batch was answered {code}: {message}");
        let one = Taken {
            actor: Some("alice".to_string()),
            denied: Some(("WRITE".to_string(), "1/1".to_string())),
            repeats: "by actor",
        };
        assert_eq!(audit.denials_since(from), vec![one], "{mode}: not exactly one denial record");
        let ages = run_stmt(&graph, &parse_any("MATCH (n) RETURN n.age AS age ORDER BY n.k").expect("parses"), BTreeMap::new());
        let ages = ages.expect("a read").rows;
        let age = |n: i64| vec![Value::Int(n)];
        assert_eq!(ages, vec![age(30), age(1), age(1)], "{mode}: the first batch alone wrote");
    }
}
