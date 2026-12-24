//! A session's records are charged to its own share of the audit trail
//! (remediation plan M28), whichever realm they are filed under: a failed
//! login to its source group's part of the share every unauthenticated peer
//! takes, repeated by its address; an authenticated session's denial to its
//! bound realm's, repeated
//! by its principal; and an administrative statement naming another tenant's
//! realm — filed under that realm (M32), refused or not — to the session's
//! own realm's, so a tenant cannot spend another's share by naming it.

use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use engram_audit::AuditEvent;
use engram_authz::{
    Action, ChainAuthenticator, Effect, Grant, LocalAccount, LocalAuthenticator, Lockout, LoginThrottle,
    PolicySnapshot, Principal, Resource, ThrottleConfig, hash_password,
};
use engram_bolt::{
    AdminContext, AdminExecutor, AdminRefusal, AuditRefused, AuditShare, AuditSink, AuditTicket, BookmarkKey,
    BoltServer, Charge, Decoder, GraphResolver, Pack, Repeats, ResolveError, SessionSecurity,
};
use engram_crypto::{Dek, DeterministicKeyRng, KeyEpoch, KeyId};
use engram_cypher::{AdminCmd, Value};
use engram_graph::{Graph, QueryResult};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// One record as the sink was asked to take it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Taken {
    filed: Realm,
    share: AuditShare,
    repeats: Option<String>,
    event: &'static str,
}

#[derive(Default)]
struct Charges(Mutex<Vec<Taken>>);

impl AuditSink for Charges {
    fn record(&self, _: u64, _: Realm, _: Option<&Principal>, _: AuditEvent) -> Result<Option<AuditTicket>, AuditRefused> {
        panic!("a session's record was taken without naming its share of the trail");
    }

    fn record_charged(
        &self,
        _: u64,
        realm: Realm,
        _: Option<&Principal>,
        charge: Charge<'_>,
        e: AuditEvent,
    ) -> Result<Option<AuditTicket>, AuditRefused> {
        let repeats = match charge.repeats {
            Repeats::Never => None,
            Repeats::BySource(s) => Some(format!("source {s}")),
            Repeats::ByActor => Some("actor".into()),
        };
        self.0.lock().expect("lock").push(Taken {
            filed: realm,
            share: charge.share,
            repeats,
            event: e.name(),
        });
        Ok(None)
    }
}

/// An executor that refuses everything, as one refusing for want of a right
/// does: filed under the realm the statement names. It counts the statements
/// that reach it.
#[derive(Default)]
struct Refuses(AtomicU64);

impl AdminExecutor for Refuses {
    fn execute(&self, cx: &mut AdminContext<'_>, cmd: &AdminCmd) -> Result<QueryResult, AdminRefusal> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Some(r) = self.realm_named(cmd) {
            cx.caller.realm = r;
        }
        let digest = engram_audit::StatementDigest(cx.caller.statement);
        let _ = cx.record_refusal(AuditEvent::denied("ROTATE KEYS", engram_audit::SchemaName("keys".into()), digest));
        Err(AdminRefusal::forbidden("this session may not rotate keys"))
    }

    fn realm_named(&self, cmd: &AdminCmd) -> Option<Realm> {
        match cmd {
            AdminCmd::RotateKeys { realm } => Some(Realm(*realm)),
            _ => None,
        }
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

fn tags(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
        at += 2;
        if size == 0 {
            if let Ok(Pack::Struct { tag, .. }) = Decoder::new(&payload).decode() {
                out.push(tag);
            }
            payload.clear();
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

fn run(s: &mut BoltServer, q: &str) -> Vec<u8> {
    let mut b = msg(0x10, vec![Pack::Value(Value::Str(q.into())), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    b.extend(msg(0x0F, vec![]));
    tags(&s.feed(&b).expect("run"))
}

fn logon(s: &mut BoltServer, password: &str) -> u8 {
    s.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
    assert_eq!(tags(&s.feed(&msg(0x01, vec![map(&[])])).expect("hello")), vec![0x70]);
    let logon = msg(
        0x6A,
        vec![map(&[
            ("scheme", Value::Str("basic".into())),
            ("principal", Value::Str("alice".into())),
            ("credentials", Value::Str(password.into())),
        ])],
    );
    tags(&s.feed(&logon).expect("logon"))[0]
}

#[test]
fn a_session_charges_its_records_to_its_own_share_of_the_trail() {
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
    let clock = Arc::new(AtomicU64::new(1_000_000));
    let charges = Arc::new(Charges::default());
    let refuses = Arc::new(Refuses::default());
    let security = Arc::new(SessionSecurity {
        authenticator: Arc::new(ChainAuthenticator::new().with(Arc::new(local))),
        policy: Arc::new(move || Arc::clone(&snap)),
        clock: Arc::new(move || clock.load(std::sync::atomic::Ordering::Relaxed)),
        throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
        audit: Arc::clone(&charges) as Arc<dyn AuditSink>,
        bookmarks: Arc::new(BookmarkKey::new(&dek)),
        max_token_lifetime_ms: None,
        default_namespace: Namespace(1),
        admin: Some(Arc::clone(&refuses) as Arc<dyn AdminExecutor>),
        admin_step_up: false,
        prepare: None,
        keys_unavailable: None,
        limits: None,
        certificate_revoked: None,
    });
    let graph = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let session = || {
        let g = Arc::clone(&graph);
        let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
            if (r, n) == (Realm(1), Namespace(1)) { Ok(Arc::clone(&g)) } else { Err(ResolveError::NotServed) }
        });
        let mut s = BoltServer::routed(resolver, Arc::clone(&graph));
        s.set_security(Arc::clone(&security));
        // Over TLS, as production serves, so an administrative statement is
        // not refused for its transport (decision D11): the executor refuses
        // it.
        s.set_transport(true, true);
        s.set_peer_addr("10.0.0.28".into());
        s
    };
    let taken = |event: &str| -> Vec<Taken> {
        charges.0.lock().expect("lock").iter().filter(|t| t.event == event).cloned().collect()
    };

    // A failed login: before authentication, repeated by its address.
    let mut s = session();
    assert_eq!(logon(&mut s, "wrong"), 0x7F);
    assert_eq!(
        taken("auth_failed"),
        vec![Taken {
            filed: Realm(0),
            share: AuditShare::unauthenticated("10.0.0.28"),
            repeats: Some("source 10.0.0.28".into()),
            event: "auth_failed",
        }]
    );

    // Alice, bound to realm 1: her login, and her denial, are realm 1's.
    let mut s = session();
    assert_eq!(logon(&mut s, "pw"), 0x70);
    assert_eq!(taken("auth_succeeded")[0].share, AuditShare::Realm(Realm(1)));
    assert_eq!(taken("auth_succeeded")[0].repeats, None, "a login is an act, taken every time");
    assert_eq!(run(&mut s, "CREATE (:Note)")[0], 0x7F, "a reader's write is denied");
    assert_eq!(
        taken("denied"),
        vec![Taken {
            filed: Realm(1),
            share: AuditShare::Realm(Realm(1)),
            repeats: Some("actor".into()),
            event: "denied",
        }]
    );

    // Statements naming realm 2: filed there, charged to realm 1 — by the
    // executor's refusal, and by the session's own before the executor
    // (here: inside a transaction).
    assert_eq!(run(&mut s, "ROTATE KEYS FOR REALM 2")[0], 0x7F, "refused by the executor");
    assert_eq!(
        refuses.0.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the statement never reached the executor: the session refused it first, so the share the executor's \
         refusal is charged to is not what was tested"
    );
    s.feed(&msg(0x11, vec![map(&[])])).expect("begin");
    assert_eq!(run(&mut s, "ROTATE KEYS FOR REALM 2")[0], 0x7F, "refused inside a transaction");
    let on_realm_2: Vec<Taken> = taken("denied").into_iter().filter(|t| t.filed == Realm(2)).collect();
    assert_eq!(on_realm_2.len(), 2, "both refusals are filed under realm 2: {:?}", taken("denied"));
    for t in &on_realm_2 {
        assert_eq!(
            t.share,
            AuditShare::Realm(Realm(1)),
            "a refusal filed under realm 2 was charged to realm 2's share, not the session's own: realm 1 \
             could use up realm 2's share by naming it ({t:?})"
        );
        assert_eq!(t.repeats.as_deref(), Some("actor"), "{t:?}");
    }
}
