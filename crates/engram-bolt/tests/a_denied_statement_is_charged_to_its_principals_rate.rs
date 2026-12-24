//! A denied statement is charged to its principal's statement rate
//! (remediation plan M28). Each denial is a record on the audit trail, so a
//! principal that could send denied statements uncharged could write the
//! trail as fast as its connection carries them; charged, its denials come
//! no faster than its statements, and once it is over its rate it is refused
//! as rate limited — a refusal the limiter itself counts into one record an
//! interval — before its statement's rights are even weighed. So is a
//! statement refused before it is admitted, for asking to impersonate
//! another user.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use engram_audit::AuditEvent;
use engram_authz::{
    Action, ChainAuthenticator, Effect, Grant, LimitConfig, Limiter, LocalAccount, LocalAuthenticator, Lockout,
    LoginThrottle, PolicySnapshot, Principal, Resource, ThrottleConfig, hash_password,
};
use engram_bolt::{
    AuditRefused, AuditSink, AuditTicket, BookmarkKey, BoltServer, Decoder, GraphResolver, Pack, ResolveError,
    SessionSecurity,
};
use engram_crypto::{Dek, DeterministicKeyRng, KeyEpoch, KeyId};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Every event recorded, in order.
#[derive(Default)]
struct Recorded(Mutex<Vec<AuditEvent>>);

impl AuditSink for Recorded {
    fn record(&self, _: u64, _: Realm, _: Option<&Principal>, e: AuditEvent) -> Result<Option<AuditTicket>, AuditRefused> {
        self.0.lock().expect("lock").push(e);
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

/// The failure code a RUN was answered with, or `None` for a success.
fn answer(s: &mut BoltServer, q: &str) -> Option<String> {
    answer_with(s, q, &[])
}

/// [`answer`], for a RUN carrying `extras`.
fn answer_with(s: &mut BoltServer, q: &str, extras: &[(&str, Value)]) -> Option<String> {
    let mut b = msg(0x10, vec![Pack::Value(Value::Str(q.into())), map(&[]), map(extras)]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    let r = replies(&s.feed(&b).expect("run"));
    let failed = match r.first() {
        Some((0x7F, m)) => match m.get("code") {
            Some(Value::Str(c)) => Some(c.clone()),
            other => panic!("a failure with no code: {other:?}"),
        },
        Some((0x70, _)) => None,
        other => panic!("RUN was answered {other:?}"),
    };
    if failed.is_some() {
        assert_eq!(replies(&s.feed(&msg(0x0F, vec![])).expect("reset")).last().map(|r| r.0), Some(0x70));
    }
    failed
}

const FORBIDDEN: &str = "Neo.ClientError.Security.Forbidden";
const RATE_LIMITED: &str = "Neo.TransientError.General.RateLimitExceeded";

#[test]
fn a_denied_statement_is_charged_to_its_principals_rate() {
    let rng = DeterministicKeyRng::from_seed(28);
    let local = LocalAuthenticator::with_kdf(
        vec![LocalAccount {
            subject: "alice".into(),
            verifier: hash_password("pw", &rng, (64, 1, 1)).expect("hash"),
            realms: [Realm(1)].into_iter().collect(),
            roles: ["reader".to_string()].into_iter().collect(),
            disabled: false,
        }],
        Lockout::default(),
        &rng,
        (64, 1, 1),
    );
    let mut snap = PolicySnapshot::new();
    snap.declare_role("reader", None).expect("role");
    snap.grant(Grant::new("reader", Effect::Allow, Action::Read, Resource::Realm(Realm(1))).expect("g"))
        .expect("grant");
    let snap = Arc::new(snap);
    let dek = Dek::generate(
        KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)),
        &rng,
    )
    .expect("key");
    // A clock that stands still: the bucket refills nothing during the test.
    let clock = Arc::new(AtomicU64::new(1_000_000));
    let c = Arc::clone(&clock);
    let audit = Arc::new(Recorded::default());
    let security = Arc::new(SessionSecurity {
        authenticator: Arc::new(ChainAuthenticator::new().with(Arc::new(local))),
        policy: Arc::new(move || Arc::clone(&snap)),
        clock: Arc::new(move || c.load(Ordering::Relaxed)),
        throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
        audit: Arc::clone(&audit) as Arc<dyn AuditSink>,
        bookmarks: Arc::new(BookmarkKey::new(&dek)),
        max_token_lifetime_ms: None,
        default_namespace: Namespace(1),
        admin: None,
        admin_step_up: true,
        prepare: None,
        keys_unavailable: None,
        // Three statements from rest, and one a second after.
        limits: Some(Arc::new(Limiter::new(LimitConfig {
            statements_per_sec: 1,
            statement_burst: 3,
            ..LimitConfig::default()
        }))),
        certificate_revoked: None,
    });
    let graph = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let g = Arc::clone(&graph);
    let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
        if (r, n) == (Realm(1), Namespace(1)) { Ok(Arc::clone(&g)) } else { Err(ResolveError::NotServed) }
    });
    let mut s = BoltServer::routed(resolver, graph);
    s.set_security(security);
    s.set_peer_addr("10.0.0.28".into());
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

    // A reader's writes are denied — and each is a statement of her three.
    for i in 0..3 {
        assert_eq!(answer(&mut s, "CREATE (:Note)").as_deref(), Some(FORBIDDEN), "denial {i}");
    }
    // Her rate is spent on them: the next denied statement is refused as
    // rate limited, and so is the read she is allowed.
    assert_eq!(
        answer(&mut s, "CREATE (:Note)").as_deref(),
        Some(RATE_LIMITED),
        "a fourth denied statement was answered as a denial: denied statements are not charged to their \
         principal's statement rate, so a principal can write denials onto the audit trail without limit"
    );
    assert_eq!(answer(&mut s, "RETURN 1").as_deref(), Some(RATE_LIMITED), "her rate was spent on denials");
    let events = audit.0.lock().expect("lock");
    let denials = events.iter().filter(|e| matches!(e, AuditEvent::Denied { .. })).count();
    assert_eq!(denials, 3, "only the statements within her rate reached the denial path: {events:?}");
    assert!(
        events.iter().any(|e| matches!(e, AuditEvent::RateLimited { .. })),
        "the refusal past her rate is not on the record: {events:?}"
    );
    drop(events);

    // A second later she has one more statement, and a read runs.
    clock.fetch_add(1_000, Ordering::Relaxed);
    assert_eq!(answer(&mut s, "RETURN 1"), None, "the bucket refilled");

    // A statement asking to run as another user is refused before anything
    // else about it is decided, and on the record: a denied statement too,
    // charged to her rate like the rest.
    clock.fetch_add(3_000, Ordering::Relaxed);
    let imp = [("imp_user", Value::Str("bob".into()))];
    for i in 0..3 {
        assert_eq!(answer_with(&mut s, "RETURN 1", &imp).as_deref(), Some(FORBIDDEN), "impersonation {i}");
    }
    assert_eq!(
        answer_with(&mut s, "RETURN 1", &imp).as_deref(),
        Some(RATE_LIMITED),
        "a fourth impersonation request was answered as a denial: a RUN carrying `imp_user` is refused, and \
         recorded, before it is charged to its principal's statement rate, so it can write denials onto the \
         audit trail without limit"
    );
    let events = audit.0.lock().expect("lock");
    let impersonations = events
        .iter()
        .filter(|e| matches!(e, AuditEvent::Denied { action, .. } if action == "IMPERSONATE"))
        .count();
    assert_eq!(impersonations, 3, "only the requests within her rate reached the denial path: {events:?}");
}
