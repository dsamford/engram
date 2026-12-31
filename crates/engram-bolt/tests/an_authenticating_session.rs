//! An authenticating Bolt session (security milestone §4.2), sans-io: the
//! coordinate is bound at LOGON and only if proven, nothing about the server
//! is said before authentication, every statement is authorized and
//! revalidated, the trace marker is a privilege, and bookmarks are opaque and
//! realm-bound.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use engram_audit::{AuditEvent, Party, SOURCE_ISSUER};
use engram_authz::{
    Action, AuthError, AuthMethod, Authenticator, ChainAuthenticator, Credentials, Effect, Grant,
    LocalAccount, LocalAuthenticator, Lockout, LoginThrottle, PolicySnapshot, Principal,
    PrincipalParts, Resource, SessionPolicy, ThrottleConfig, hash_password,
};
use engram_bolt::{
    AUDIT_UNAVAILABLE, AdminContext, AdminExecutor, AdminRefusal, AuditRefused, AuditSink, AuditTicket, BookmarkKey,
    BoltServer, Decoder, GraphResolver, KeysUnavailable, Pack, ResolveError, SessionSecurity,
};
use engram_crypto::{
    Dek, DeterministicKeyRng, KeyEpoch, KeyId, KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable,
};
use engram_cypher::{AdminCmd, Value};
use engram_graph::{CheckpointReport, Graph, QueryResult};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const CHEAP: (u32, u32, u32) = (64, 1, 1);

/// A bearer "token" authenticator for tests: the token names a subject, an
/// expiry and optionally a role, `subject:expires_at_ms[:role]` — `reader`
/// when it names none.
struct Tokens;

impl Authenticator for Tokens {
    fn accepts(&self, c: &Credentials<'_>) -> bool {
        matches!(c, Credentials::Bearer { .. })
    }
    fn authenticate(&self, c: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
        let Credentials::Bearer { token } = *c else {
            return Err(AuthError::Malformed);
        };
        let (sub, rest) = token.split_once(':').ok_or(AuthError::Malformed)?;
        let (exp, role) = rest.split_once(':').unwrap_or((rest, "reader"));
        Ok(Principal::new(PrincipalParts {
            subject: sub.into(),
            issuer: "https://idp.test".into(),
            realms: [Realm(1)].into_iter().collect(),
            roles: [role.to_string()].into_iter().collect(),
            authenticated_at_ms: now_ms,
            expires_at_ms: Some(exp.parse().map_err(|_| AuthError::Malformed)?),
            method: Some(AuthMethod::Oidc),
            ..PrincipalParts::default()
        }))
    }
    /// The subject the token names, before anything checks it.
    fn claimed(&self, c: &Credentials<'_>) -> Option<String> {
        let Credentials::Bearer { token } = *c else {
            return None;
        };
        let (sub, _) = token.split_once(':')?;
        Some(engram_authz::issued_claim("https://idp.test", sub))
    }
}

/// The records taken, whether the sink is refusing — a full trail — and
/// whether it refuses privileged records alone, while it says it is
/// available.
#[derive(Default)]
struct Recorded(Mutex<Vec<(u64, Option<String>, AuditEvent)>>, AtomicBool, AtomicBool);

impl AuditSink for Recorded {
    fn record(
        &self,
        c: u64,
        _: Realm,
        actor: Option<&Principal>,
        e: AuditEvent,
    ) -> Result<Option<AuditTicket>, AuditRefused> {
        if self.1.load(Ordering::Relaxed) || (self.2.load(Ordering::Relaxed) && matches!(e, AuditEvent::Privileged { .. })) {
            return Err(AuditRefused);
        }
        self.0
            .lock()
            .expect("lock")
            .push((c, actor.map(|p| p.subject().to_string()), e));
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = tx.send(Ok(1));
        Ok(Some(rx))
    }

    fn available(&self) -> bool {
        !self.1.load(Ordering::Relaxed)
    }
}

/// A sink that has room at the availability check and none at the record —
/// the race between the two.
struct RefusesRecords;

impl AuditSink for RefusesRecords {
    fn record(&self, _: u64, _: Realm, _: Option<&Principal>, _: AuditEvent) -> Result<Option<AuditTicket>, AuditRefused> {
        Err(AuditRefused)
    }
}

struct Rig {
    clock: Arc<AtomicU64>,
    policy: Arc<RwLock<Arc<PolicySnapshot>>>,
    audit: Arc<Recorded>,
    security: Arc<SessionSecurity>,
    graphs: BTreeMap<(u32, u32), Arc<Graph>>,
    /// The one store every graph is over, for the horizon's tests.
    store: Store,
}

impl Rig {
    fn new() -> Rig {
        let rng = DeterministicKeyRng::from_seed(3);
        let acct = |s: &str, roles: &[&str], realms: &[u32]| LocalAccount {
            subject: s.into(),
            verifier: hash_password("pw", &rng, CHEAP).expect("hash"),
            realms: realms.iter().map(|r| Realm(*r)).collect(),
            roles: roles.iter().map(|r| r.to_string()).collect(),
            disabled: false,
        };
        let local = LocalAuthenticator::with_kdf(
            vec![
                acct("alice", &["reader"], &[1]),
                acct("wendy", &["writer"], &[1]),
                acct("tracy", &["reader", "tracer"], &[1]),
                acct("multi", &["reader"], &[1, 2]),
                acct("sadie", &["reader", "server_admin"], &[1]),
                acct("oscar", &["reader", "server_admin", "untraced"], &[1]),
                // A reader of realm 2 alone, so a LOGON naming nothing binds
                // realm 2's graph rather than the default.
                acct("tess", &["reader"], &[2]),
                // A key administrator: rights, no realm, no grant — a session
                // that administers and binds no graph.
                acct("kira", &["key_admin"], &[]),
                // A reader of two realms that administers one of them: a
                // LOGON naming no coordinate binds no graph, yet its reader
                // grant covers the placeholder its session then holds.
                acct("tina", &["reader", "tenant_admin:1"], &[1, 2]),
            ],
            Lockout::default(),
            &rng,
            CHEAP,
        );
        let mut snap = PolicySnapshot::new();
        snap.declare_role("reader", None).expect("role");
        snap.declare_role("writer", None).expect("role");
        snap.declare_role("tracer", None).expect("role");
        for r in [1, 2] {
            snap.grant(Grant::new("reader", Effect::Allow, Action::Read, Resource::Realm(Realm(r))).expect("g"))
                .expect("grant");
        }
        snap.grant(Grant::new("writer", Effect::Allow, Action::Read, Resource::Realm(Realm(1))).expect("g"))
            .expect("grant");
        snap.grant(Grant::new("writer", Effect::Allow, Action::Write, Resource::Realm(Realm(1))).expect("g"))
            .expect("grant");
        snap.grant(Grant::new("tracer", Effect::Allow, Action::Trace, Resource::Server).expect("g"))
            .expect("grant");
        snap.declare_role("untraced", None).expect("role");
        snap.grant(Grant::new("untraced", Effect::Deny, Action::Trace, Resource::Server).expect("g"))
            .expect("grant");
        let clock = Arc::new(AtomicU64::new(1_000_000));
        let policy = Arc::new(RwLock::new(Arc::new(snap)));
        let audit = Arc::new(Recorded::default());
        let dek = Dek::generate(
            KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)),
            &rng,
        )
        .expect("key");
        let (c, p) = (Arc::clone(&clock), Arc::clone(&policy));
        let security = Arc::new(SessionSecurity {
            authenticator: Arc::new(
                ChainAuthenticator::new()
                    .with(Arc::new(local))
                    .with(Arc::new(Tokens)),
            ),
            policy: Arc::new(move || Arc::clone(&p.read().expect("lock"))),
            clock: Arc::new(move || c.load(Ordering::Relaxed)),
            throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig {
                free_failures: 2,
                ..ThrottleConfig::default()
            }))),
            audit: Arc::clone(&audit) as Arc<dyn AuditSink>,
            bookmarks: Arc::new(BookmarkKey::new(&dek)),
            max_token_lifetime_ms: Some(3_600_000),
            default_namespace: Namespace(1),
            admin: None,
            admin_step_up: true,
            prepare: None,
            keys_unavailable: None,
            limits: None,
            certificate_revoked: None,
        });
        let store = Store::new();
        let mut graphs = BTreeMap::new();
        for (r, n) in [(1, 1), (2, 1)] {
            graphs.insert((r, n), Arc::new(Graph::new(store.clone(), Realm(r), Namespace(n))));
        }
        Rig {
            clock,
            policy,
            audit,
            security,
            graphs,
            store,
        }
    }

    fn session(&self) -> BoltServer {
        let graphs = self.graphs.clone();
        let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
            graphs.get(&(r.0, n.0)).cloned().ok_or(ResolveError::NotServed)
        });
        let mut s = BoltServer::routed(resolver, Arc::clone(&self.graphs[&(1, 1)]));
        s.set_security(Arc::clone(&self.security));
        s.set_peer_addr("10.0.0.7".into());
        s.set_serving_hint(engram_bolt::ServingHint {
            cache_budget_mb: None,
            thread_cap: Some(1),
            workers: Some(4),
        });
        s
    }

    fn advance(&self, ms: u64) {
        self.clock.fetch_add(ms, Ordering::Relaxed);
    }
}

// ─── Wire helpers ───────────────────────────────────────────────────────────

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(
        pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
    ))
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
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

const V54: [u8; 20] = [0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const V50: [u8; 20] = [0x60, 0x60, 0xB0, 0x17, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn code(m: &BTreeMap<String, Value>) -> String {
    match m.get("code") {
        Some(Value::Str(c)) => c.clone(),
        other => panic!("no failure code: {other:?}"),
    }
}

fn hello(s: &mut BoltServer, extras: &[(&str, Value)]) -> (u8, BTreeMap<String, Value>) {
    s.feed(&V54).expect("handshake");
    replies(&s.feed(&msg(0x01, vec![map(extras)])).expect("hello")).remove(0)
}

fn logon(s: &mut BoltServer, principal: &str, password: &str) -> (u8, BTreeMap<String, Value>) {
    replies(
        &s.feed(&msg(
            0x6A,
            vec![map(&[
                ("scheme", s_("basic")),
                ("principal", s_(principal)),
                ("credentials", s_(password)),
            ])],
        ))
        .expect("logon"),
    )
    .remove(0)
}

fn s_(v: &str) -> Value {
    s(v)
}

fn run(s: &mut BoltServer, q: &str) -> Vec<(u8, BTreeMap<String, Value>)> {
    let mut b = msg(0x10, vec![Pack::Value(s_(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    replies(&s.feed(&b).expect("run"))
}

fn reset(s: &mut BoltServer) {
    assert_eq!(replies(&s.feed(&msg(0x0F, vec![])).expect("reset"))[0].0, 0x70);
}

fn ready(rig: &Rig, who: &str, extras: &[(&str, Value)]) -> BoltServer {
    let mut s = rig.session();
    assert_eq!(hello(&mut s, extras).0, 0x70);
    let (tag, m) = logon(&mut s, who, "pw");
    assert_eq!(tag, 0x70, "{who} logs on: {m:?}");
    s
}

// ─── The tests ──────────────────────────────────────────────────────────────

#[test]
fn nothing_describing_the_server_is_sent_before_authentication() {
    let rig = Rig::new();
    let mut s = rig.session();
    let (tag, meta) = hello(&mut s, &[("user_agent", s_("test/1"))]);
    assert_eq!(tag, 0x70);
    let keys: Vec<&str> = meta.keys().map(String::as_str).collect();
    assert!(
        keys.iter().all(|k| ["server", "connection_id", "protocol_version"].contains(k)),
        "HELLO told an unauthenticated peer {keys:?}"
    );
    let (tag, meta) = logon(&mut s, "alice", "pw");
    assert_eq!(tag, 0x70);
    assert!(meta.contains_key(engram_bolt::SERVING_KEY), "the hint arrives after LOGON");
    assert!(s.is_authenticated());
}

/// Under authentication, HELLO names the server without its version, so a
/// peer nobody has identified is not told which build to aim at; the version
/// comes in LOGON's SUCCESS (remediation plan L2). On Bolt below 5.1, where
/// HELLO carries the credentials, its SUCCESS comes after they verify, and
/// carries the version. An agent the embedding set is its own choice, made
/// for a client that reads it, and is said as set.
#[test]
fn hello_under_security_names_no_version() {
    let versioned = s_(engram_bolt::server::DEFAULT_SERVER_AGENT);
    let rig = Rig::new();
    let mut s = rig.session();
    let (tag, meta) = hello(&mut s, &[("user_agent", s_("test/1"))]);
    assert_eq!(tag, 0x70);
    assert_eq!(meta.get("server"), Some(&s_("engram")), "HELLO told an unauthenticated peer {meta:?}");
    let (tag, meta) = logon(&mut s, "alice", "pw");
    assert_eq!(tag, 0x70);
    assert_eq!(meta.get("server"), Some(&versioned), "LOGON's SUCCESS names the version: {meta:?}");

    // A refused LOGON tells nothing more.
    let mut s = rig.session();
    hello(&mut s, &[]);
    let (tag, meta) = logon(&mut s, "tess", "wrong");
    assert_eq!(tag, 0x7F);
    assert!(!meta.contains_key("server"), "a refused LOGON named the server: {meta:?}");

    // Below 5.1: one SUCCESS, after the credentials verify.
    let mut s = rig.session();
    s.feed(&V50).expect("handshake");
    let r = replies(
        &s.feed(&msg(
            0x01,
            vec![map(&[("scheme", s_("basic")), ("principal", s_("alice")), ("credentials", s_("pw"))])],
        ))
        .expect("hello"),
    );
    assert_eq!(r[0].0, 0x70);
    assert_eq!(r[0].1.get("server"), Some(&versioned), "{r:?}");

    let mut s = rig.session();
    s.set_server_agent("Neo4j/5.26.0");
    assert_eq!(hello(&mut s, &[]).1.get("server"), Some(&s_("Neo4j/5.26.0")), "the embedding's agent, as set");
}

#[test]
fn a_hello_that_names_a_realm_it_cannot_prove_is_refused_at_logon() {
    let rig = Rig::new();
    let mut s = rig.session();
    hello(&mut s, &[("realm", Value::Int(2)), ("namespace", Value::Int(1))]);
    let (tag, m) = logon(&mut s, "alice", "pw");
    assert_eq!(tag, 0x7F);
    assert_eq!(code(&m), "Neo.ClientError.Security.Unauthorized");
    assert!(!s.is_authenticated());
    // The same claim from a principal of that realm binds it.
    let mut ok = ready(&rig, "multi", &[("realm", Value::Int(2)), ("namespace", Value::Int(1))]);
    assert_eq!(run(&mut ok, "RETURN 1").last().map(|r| r.0), Some(0x70));
    // A principal of two realms that names neither is refused as ambiguous.
    let mut s = rig.session();
    hello(&mut s, &[]);
    assert_eq!(logon(&mut s, "multi", "pw").0, 0x7F);
    let events = rig.audit.0.lock().expect("lock");
    assert!(events.iter().any(|(_, _, e)| matches!(e, AuditEvent::Denied { action, .. } if action == "BIND")));
}

/// A LOGON into a realm whose keys were destroyed is refused by name: the
/// realm was shredded. Its principal belongs to the realm and has just proven
/// its credential, so naming the shred tells it nothing it could not learn,
/// and a refusal that said only "may not open the requested graph" sent its
/// operator looking for a grant that was never the cause. A principal that
/// does not belong to the realm is refused as before, and learns nothing of
/// another tenant's realm.
#[test]
fn a_logon_into_a_shredded_realm_names_the_shred() {
    let rig = Rig::new();
    change_policy(&rig, |p| p.shred(Realm(2)));
    for (who, hello_names) in [("tess", None), ("multi", Some(2))] {
        let mut s = rig.session();
        let named: Vec<(&str, Value)> = hello_names.map(|r| ("realm", Value::Int(r))).into_iter().collect();
        assert_eq!(hello(&mut s, &named).0, 0x70);
        let (tag, m) = logon(&mut s, who, "pw");
        assert_eq!(tag, 0x7F, "{who} logged on to a shredded realm: {m:?}");
        assert_eq!(code(&m), "Neo.ClientError.Security.Unauthorized", "{who}: {m:?}");
        assert!(message(&m).contains("realm 2 was shredded"), "{who}'s refusal does not name the shred: {m:?}");
        assert!(!s.is_authenticated());
    }
    let mut s = rig.session();
    assert_eq!(hello(&mut s, &[("realm", Value::Int(2))]).0, 0x70);
    let (tag, m) = logon(&mut s, "alice", "pw");
    assert_eq!(tag, 0x7F);
    assert!(
        !message(&m).contains("shredded"),
        "a principal outside the realm was told another tenant's realm was shredded: {m:?}"
    );
    // Its other realm is untouched.
    let mut ok = ready(&rig, "multi", &[("realm", Value::Int(1))]);
    assert_eq!(run(&mut ok, "RETURN 1").last().map(|r| r.0), Some(0x70));
}

/// A session still open when its realm is shredded, or its namespace
/// dropped, has every statement it sends after it refused at authorization.
/// The statement was parsed through its worker's statement cache before
/// that, so its text, literals and all, went back into the cache under the
/// scope the shred's forget had just let go of (the follow-up L-1185), and
/// stayed there for as long as the cache kept it (ledger L-1576). A
/// statement of a coordinate whose keys were destroyed is parsed uncached:
/// refused, with nothing of it kept, while a live coordinate's statements
/// are cached as before.
#[test]
fn an_open_sessions_statement_after_a_shred_or_a_drop_is_not_cached_again() {
    for (gone, forget) in [
        ("shredded", (|p: &mut PolicySnapshot| p.shred(Realm(1))) as fn(&mut PolicySnapshot)),
        ("dropped", |p: &mut PolicySnapshot| p.drop_namespace(Realm(1), Namespace(1))),
    ] {
        let rig = Rig::new();
        let cache = Arc::new(engram_cypher::StatementCache::new(64, 1 << 20));
        let mut s = ready(&rig, "alice", &[]);
        s.set_statement_cache(Some(Arc::clone(&cache)));
        // The control: a live coordinate's statement is cached.
        let r = run(&mut s, "MATCH (n:Secret {email: 'kept@example.com'}) RETURN n");
        assert_eq!(r.last().map(|r| r.0), Some(0x70), "{gone}: the control: {r:?}");
        assert_eq!(cache.stats_for((1, 1)).entries, 1, "{gone}: the premise: the session's statements are cached");
        // What the server does at the shred or the drop: the policy says
        // so, and every worker's cache lets go of the scope.
        change_policy(&rig, forget);
        cache.forget_realm(1);
        assert_eq!(cache.stats_for((1, 1)).entries, 0, "{gone}: the fixture: the forget let go of the scope");
        let r = run(&mut s, "MATCH (n:Secret {email: 'victim@example.com'}) RETURN n");
        assert_eq!(r[0].0, 0x7F, "{gone}: a statement of a {gone} coordinate was not refused: {r:?}");
        assert_eq!(
            cache.stats_for((1, 1)).entries,
            0,
            "{gone}: the refused statement's text, its literal included, was cached again under the {gone} scope"
        );
        reset(&mut s);
        // Another realm's sessions are cached as before.
        let mut other = ready(&rig, "tess", &[]);
        other.set_statement_cache(Some(Arc::clone(&cache)));
        assert_eq!(run(&mut other, "RETURN 2").last().map(|r| r.0), Some(0x70), "{gone}");
        assert_eq!(cache.stats_for((2, 1)).entries, 1, "{gone}: a live realm's statement was not cached");
    }
}

#[test]
fn a_wrong_password_is_refused_audited_and_throttled() {
    let rig = Rig::new();
    for _ in 0..3 {
        let mut s = rig.session();
        hello(&mut s, &[]);
        let (tag, m) = logon(&mut s, "alice", "wrong");
        assert_eq!(tag, 0x7F);
        assert_eq!(code(&m), "Neo.ClientError.Security.Unauthorized");
        assert_eq!(m.get("message"), Some(&s_("authentication failed")));
        let mut t = s.take_audit_tickets();
        assert_eq!(t.len(), 1, "the refusal waits on its audit record");
        assert_eq!(t.remove(0).recv().expect("ticket"), Ok(1));
    }
    // The third failure crossed the free allowance: the next attempt, even
    // with the right password, is throttled.
    let mut s = rig.session();
    hello(&mut s, &[]);
    let (tag, m) = logon(&mut s, "alice", "pw");
    assert_eq!(tag, 0x7F);
    assert_eq!(code(&m), "Neo.ClientError.Security.AuthenticationRateLimit");
    let events = rig.audit.0.lock().expect("lock");
    assert_eq!(
        events.iter().filter(|(_, _, e)| matches!(e, AuditEvent::AuthFailed { .. })).count(),
        3
    );
}

/// A throttled LOGON is refused without saying when to retry (the owner's
/// decision of 2026-10-17, item 66): a wait time would tell a password
/// guesser when to send his next guess. Its FAILURE carries no
/// `retry_after_ms`, whether the throttle refused it before its credential
/// was looked at or where it waited to be verified, the throttle asked again
/// once others had failed meanwhile. A LOGON nothing could verify, which
/// decided nothing about its credential, does say when to retry
/// (`a_logon_nothing_could_verify_says_when_to_retry`).
#[test]
fn a_throttled_logons_failure_carries_no_retry_hint() {
    let rig = Rig::new();
    // Handed over to be verified before any failure: the throttle let it by.
    let (mut waited, pending) = deferred(&rig, "alice", "pw");
    for _ in 0..3 {
        let mut s = rig.session();
        hello(&mut s, &[]);
        assert_eq!(logon(&mut s, "alice", "wrong").0, 0x7F);
    }
    let mut s = rig.session();
    hello(&mut s, &[]);
    let (tag, m) = logon(&mut s, "alice", "pw");
    assert_eq!((tag, code(&m).as_str()), (0x7F, "Neo.ClientError.Security.AuthenticationRateLimit"));
    assert_eq!(retry_after(&m), None, "a LOGON the throttle refused said when to retry: {m:?}");
    waited.deliver_logon(pending.authenticate());
    let r = replies(&waited.feed(&[]).expect("the verdict"));
    assert_eq!(
        (r[0].0, code(&r[0].1).as_str()),
        (0x7F, "Neo.ClientError.Security.AuthenticationRateLimit"),
        "the throttle was not asked again where the LOGON waited: {r:?}"
    );
    assert_eq!(retry_after(&r[0].1), None, "a LOGON the throttle refused where it waited said when to retry: {r:?}");
}

#[test]
fn a_pre_5_1_client_authenticates_in_hello_or_is_refused_there() {
    let rig = Rig::new();
    let mut s = rig.session();
    s.feed(&V50).expect("handshake");
    let r = replies(&s.feed(&msg(0x01, vec![map(&[("user_agent", s_("old/4"))])])).expect("hello"));
    assert_eq!(r[0].0, 0x7F, "no credentials, no session");
    let mut s = rig.session();
    s.feed(&V50).expect("handshake");
    let r = replies(
        &s.feed(&msg(
            0x01,
            vec![map(&[
                ("scheme", s_("basic")),
                ("principal", s_("alice")),
                ("credentials", s_("pw")),
            ])],
        ))
        .expect("hello"),
    );
    assert_eq!(r[0].0, 0x70);
    assert_eq!(run(&mut s, "RETURN 1").last().map(|r| r.0), Some(0x70));
}

#[test]
fn every_statement_is_authorized_by_what_it_does() {
    let rig = Rig::new();
    let mut reader = ready(&rig, "alice", &[]);
    assert_eq!(run(&mut reader, "MATCH (n) RETURN count(n)").last().map(|r| r.0), Some(0x70));
    let denied = run(&mut reader, "CREATE (:X)");
    assert_eq!(denied[0].0, 0x7F);
    assert_eq!(code(&denied[0].1), "Neo.ClientError.Security.Forbidden");
    reset(&mut reader);
    let r = replies(&reader.feed(&msg(0x10, vec![Pack::Value(s_("CREATE INDEX i FOR (n:X) ON (n.p)")), map(&[]), map(&[])])).expect("run"));
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden", "schema needs SchemaWrite");
    let mut writer = ready(&rig, "wendy", &[]);
    assert_eq!(run(&mut writer, "CREATE (:X)").last().map(|r| r.0), Some(0x70));
    let events = rig.audit.0.lock().expect("lock");
    let denial = events
        .iter()
        .find_map(|(_, who, e)| match e {
            AuditEvent::Denied { action, statement, .. } if action == "WRITE" => Some((who.clone(), *statement)),
            _ => None,
        })
        .expect("the denial is audited");
    assert_eq!(denial.0.as_deref(), Some("alice"));
    assert_eq!(
        denial.1 .0,
        engram_bolt::statement_digest("CREATE (:X)"),
        "by digest, never by text"
    );
}

#[test]
fn the_statement_digest_masks_every_literal_and_keeps_the_shape() {
    let d = engram_bolt::statement_digest;
    assert_eq!(
        d("MATCH (u {ssn: '123-45-6789'}) RETURN u"),
        d("MATCH (u {ssn: '987-65-4321'}) RETURN u"),
        "a literal cannot be recovered by guessing it against the digest"
    );
    assert_ne!(d("MATCH (u {ssn: 'x'}) RETURN u"), d("MATCH (u {name: 'x'}) RETURN u"));
    assert_eq!(d("RETURN 1"), d("RETURN 2"));
    // A boolean is a literal too, though the lexer spells it as a keyword:
    // guessed against the digest, it would be the one bit a log line's
    // shape beside the digest hides.
    assert_eq!(d("MATCH (u {admin: true}) RETURN u"), d("MATCH (u {admin: false}) RETURN u"));
    assert_ne!(d("RETURN $a"), d("RETURN $b"));
}

#[test]
fn an_expired_token_cannot_start_a_statement_and_its_open_transaction_is_rolled_back() {
    let rig = Rig::new();
    let exp = rig.clock.load(Ordering::Relaxed) + 60_000;
    let mut s = rig.session();
    hello(&mut s, &[]);
    let r = replies(
        &s.feed(&msg(0x6A, vec![map(&[("scheme", s_("bearer")), ("credentials", s_(&format!("bob:{exp}")))])]))
            .expect("logon"),
    );
    assert_eq!(r[0].0, 0x70, "{:?}", r[0].1);
    let begin = replies(&s.feed(&msg(0x11, vec![map(&[])])).expect("begin"));
    assert_eq!(begin[0].0, 0x70);
    rig.advance(60_000);
    let r = run(&mut s, "RETURN 1");
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.TokenExpired");
}

/// A reply message's tag and its first field as a map, as [`replies`] reads it.
type Reply = (u8, BTreeMap<String, Value>);

/// PULL `n` records of the most recent stream: the rows sent, and the
/// summary or failure that ended the reply.
fn pull(s: &mut BoltServer, n: i64) -> (Vec<Vec<Value>>, Reply) {
    let bytes = s.feed(&msg(0x3F, vec![map(&[("n", Value::Int(n))])])).expect("pull");
    let last = replies(&bytes).pop().expect("PULL is answered");
    (rows(&bytes), last)
}

/// Token expiry mid-stream (security milestone §4.2): a stream opened before
/// the credential expired drains after it, every record of it, and the
/// session's next statement is refused with `TokenExpired` — the code a
/// driver re-authenticates on. Bolt has no server-initiated
/// re-authentication, and a result cut part way reads as a network fault:
/// its rows were built, and authorized, before the expiry.
///
/// The watchdog's sweep of the result ledger (remediation plan M40) releases
/// what a session whose credential expired left behind, since such a session
/// may send nothing more. It released a stream its client was still pulling
/// too, at the first sweep after the expiry. It leaves one a PULL has read
/// within [`engram_bolt::results::EXPIRED_STREAM_IDLE_MS`], and lets go of one
/// that has gone that long without — a PULL of no records reads nothing — and
/// of one still read [`engram_bolt::results::EXPIRED_STREAM_DRAIN_MS`] after
/// the expiry.
#[test]
fn a_stream_opened_before_expiry_drains_after_it() {
    let rig = Rig::new();
    let ledger = engram_bolt::ResultLedger::new(0);
    let now = |rig: &Rig| rig.clock.load(Ordering::Relaxed);
    let sweep = |rig: &Rig| ledger.sweep(&rig.security.policy.snapshot(), now(rig));
    let logged_on = |exp: u64| {
        let mut s = rig.session();
        s.set_result_ledger(Arc::clone(&ledger));
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        let r = replies(
            &s.feed(&msg(0x6A, vec![map(&[("scheme", s_("bearer")), ("credentials", s_(&format!("bob:{exp}")))])]))
                .expect("logon"),
        );
        assert_eq!(r[0].0, 0x70, "bob logs on: {:?}", r[0].1);
        s
    };
    let idle = engram_bolt::results::EXPIRED_STREAM_IDLE_MS;
    let ints = |range: std::ops::RangeInclusive<i64>| range.map(|i| vec![Value::Int(i)]).collect::<Vec<_>>();

    let mut s = logged_on(now(&rig) + 1_000);
    let opened = send(&mut s, 0x10, vec![Pack::Value(s_("UNWIND range(1, 10) AS i RETURN i")), map(&[]), map(&[])]);
    assert_eq!(opened[0].0, 0x70, "RUN: {opened:?}");
    let (first, more) = pull(&mut s, 3);
    assert_eq!(first, ints(1..=3));
    assert_eq!(more.1.get("has_more"), Some(&Value::Bool(true)));
    // The credential expires a second later, and the watchdog sweeps.
    rig.advance(1_000);
    assert_eq!(sweep(&rig), 0, "the watchdog released a stream its client was pulling when its credential expired");
    rig.advance(idle - 1 - 1_000);
    assert_eq!(sweep(&rig), 0, "released before the stream had gone {idle} ms without a PULL");
    let (next, more) = pull(&mut s, 3);
    assert_eq!(next, ints(4..=6), "a PULL after the expiry: {more:?}");
    assert_eq!(more.1.get("has_more"), Some(&Value::Bool(true)));
    // Each PULL keeps it: the last was a moment ago.
    rig.advance(idle - 1);
    assert_eq!(sweep(&rig), 0, "released though its last PULL was {} ms ago", idle - 1);
    let (rest, done) = pull(&mut s, -1);
    assert_eq!(rest, ints(7..=10), "the stream did not drain: {done:?}");
    assert_eq!(done.0, 0x70, "{done:?}");
    // The next statement is the boundary the expiry is refused at.
    let r = run(&mut s, "RETURN 1");
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.TokenExpired");

    // A stream its client stopped pulling is released once it has gone that
    // long without a PULL, and its client is told why.
    let mut parked = logged_on(now(&rig) + 30_000);
    let opened = send(&mut parked, 0x10, vec![Pack::Value(s_("UNWIND range(1, 10) AS i RETURN i")), map(&[]), map(&[])]);
    assert_eq!(opened[0].0, 0x70, "RUN: {opened:?}");
    assert_eq!(pull(&mut parked, 1).0, ints(1..=1));
    rig.advance(30_000);
    assert_eq!(sweep(&rig), 0, "released at the expiry, {} ms after its last PULL", 30_000);
    rig.advance(idle - 30_000);
    assert_eq!(sweep(&rig), 1, "a stream {idle} ms without a PULL after its credential expired was kept");
    let (none, failed) = pull(&mut parked, -1);
    assert!(none.is_empty(), "{none:?}");
    assert_eq!(code(&failed.1), "Neo.ClientError.Security.TokenExpired");

    // A PULL or a DISCARD of no records reads nothing, so it keeps nothing:
    // one sent a moment before each minute is up, by a client holding its
    // rows past its credential, leaves the stream to go as one its client
    // stopped reading. It is refused, as Neo4j refuses a size below one,
    // and the session, failed, ignores what follows until RESET.
    let mut renewing = logged_on(now(&rig) + 1_000);
    let opened = send(&mut renewing, 0x10, vec![Pack::Value(s_("UNWIND range(1, 10) AS i RETURN i")), map(&[]), map(&[])]);
    assert_eq!(opened[0].0, 0x70, "RUN: {opened:?}");
    assert_eq!(pull(&mut renewing, 1).0, ints(1..=1));
    rig.advance(1_000);
    let mut answered = vec![pull(&mut renewing, 0).1];
    rig.advance(idle - 1 - 1_000);
    answered.push(pull(&mut renewing, 0).1);
    answered.extend(send(&mut renewing, 0x2F, vec![map(&[("n", Value::Int(0))])]));
    rig.advance(1);
    assert_eq!(
        sweep(&rig),
        1,
        "PULLs and DISCARDs of no records kept a stream {idle} ms past its last read: {answered:?}"
    );
    assert_eq!(answered[0].0, 0x7F, "a PULL of no records: {answered:?}");
    assert_eq!(code(&answered[0].1), "Neo.ClientError.Request.Invalid", "{answered:?}");
    assert!(answered[1..].iter().all(|r| r.0 == 0x7E), "what a failed session ignores: {answered:?}");

    // However often it is read, a stream is not kept past the drain's bound:
    // that long after the expiry, the next sweep releases it, though its
    // client pulled a record a moment ago.
    let drain = engram_bolt::results::EXPIRED_STREAM_DRAIN_MS;
    let mut trickle = logged_on(now(&rig) + 1_000);
    let opened =
        send(&mut trickle, 0x10, vec![Pack::Value(s_("UNWIND range(1, 1000) AS i RETURN i")), map(&[]), map(&[])]);
    assert_eq!(opened[0].0, 0x70, "RUN: {opened:?}");
    rig.advance(1_000);
    let expired = now(&rig);
    let mut pulled = pull(&mut trickle, 1).0.len();
    while now(&rig) + (idle - 1) < expired + drain {
        rig.advance(idle - 1);
        assert_eq!(sweep(&rig), 0, "released {} ms after the expiry, its client reading it", now(&rig) - expired);
        let (records, more) = pull(&mut trickle, 1);
        assert_eq!(more.1.get("has_more"), Some(&Value::Bool(true)), "{more:?}");
        pulled += records.len();
    }
    assert!(pulled > 1, "the drain's bound is no more than a minute: {pulled} records read before it");
    rig.advance(expired + drain - now(&rig));
    assert_eq!(
        sweep(&rig),
        1,
        "a stream its client read each {} ms was kept {drain} ms past its credential's expiry",
        idle - 1
    );
    let (none, failed) = pull(&mut trickle, -1);
    assert!(none.is_empty(), "{none:?}");
    assert_eq!(code(&failed.1), "Neo.ClientError.Security.TokenExpired");

    // A revocation is not an expiry: the stream of a revoked session goes at
    // the next sweep, though its credential expired too and its client is
    // reading it.
    let mut revoked = logged_on(now(&rig) + 1_000);
    let opened = send(&mut revoked, 0x10, vec![Pack::Value(s_("UNWIND range(1, 10) AS i RETURN i")), map(&[]), map(&[])]);
    assert_eq!(opened[0].0, 0x70, "RUN: {opened:?}");
    assert_eq!(pull(&mut revoked, 1).0, ints(1..=1));
    rig.advance(1_000);
    assert_eq!(sweep(&rig), 0);
    {
        let mut guard = rig.policy.write().expect("lock");
        let mut next = (**guard).clone();
        next.revoke_sessions("https://idp.test", "bob", now(&rig));
        *guard = Arc::new(next);
    }
    assert_eq!(sweep(&rig), 1, "a revoked session's stream was kept because its credential had expired as well");
    assert_eq!(code(&pull(&mut revoked, -1).1 .1), "Neo.ClientError.Security.Unauthorized");
}

/// The drain is the server's to lower (the owner's decision of 2026-10-17,
/// item 65), and a PULL holds to it whether or not the watchdog has swept
/// yet: with the drain at 0, a stream opened before the credential expired
/// stops at the expiry — the first PULL after it is refused, `TokenExpired`,
/// and the stream is let go of — and with a drain of a minute, the client
/// reads it until a minute after the expiry and no longer.
#[test]
fn a_pull_past_the_expired_stream_drain_is_refused_without_waiting_for_the_sweep() {
    let rig = Rig::new();
    let now = |rig: &Rig| rig.clock.load(Ordering::Relaxed);
    let ints = |range: std::ops::RangeInclusive<i64>| range.map(|i| vec![Value::Int(i)]).collect::<Vec<_>>();
    for drain in [0, 60_000] {
        let ledger = engram_bolt::ResultLedger::with_expired_stream_drain(0, drain);
        let exp = now(&rig) + 1_000;
        let mut s = rig.session();
        s.set_result_ledger(Arc::clone(&ledger));
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        let r = replies(
            &s.feed(&msg(0x6A, vec![map(&[("scheme", s_("bearer")), ("credentials", s_(&format!("bob:{exp}")))])]))
                .expect("logon"),
        );
        assert_eq!(r[0].0, 0x70, "bob logs on: {:?}", r[0].1);
        let opened = send(&mut s, 0x10, vec![Pack::Value(s_("UNWIND range(1, 10) AS i RETURN i")), map(&[]), map(&[])]);
        assert_eq!(opened[0].0, 0x70, "RUN: {opened:?}");
        assert_eq!(pull(&mut s, 2).0, ints(1..=2), "drain {drain}: before the expiry");
        rig.advance(1_000 + drain.saturating_sub(1));
        if drain > 0 {
            assert_eq!(pull(&mut s, 2).0, ints(3..=4), "drain {drain}: a moment before the drain's end");
            rig.advance(1);
        }
        let (none, failed) = pull(&mut s, -1);
        assert!(none.is_empty(), "drain {drain}: read past the drain's end: {none:?}");
        assert_eq!(code(&failed.1), "Neo.ClientError.Security.TokenExpired", "drain {drain}: {failed:?}");
        assert_eq!(ledger.open(), 0, "drain {drain}: the refused stream's hold was kept");
    }
}

/// A client certificate the transport verified for a connection, valid
/// through `not_after_ms`: what a connection presents beside the password or
/// token its session logs on with.
fn presented(not_after_ms: u64) -> engram_authz::PeerCert {
    engram_authz::PeerCert {
        subject_dn: "CN=worker".into(),
        san_uris: vec!["spiffe://engram.test/worker".into()],
        spki_sha256: [7; 32],
        root_spki_sha256: Some([9; 32]),
        administrative: false,
        not_after_ms: Some(not_after_ms),
        chain_serials: Vec::new(),
    }
}

/// A session that logged on with a password or a token, on a connection that
/// presented a client certificate, is held to the certificate's notAfter as
/// well as to its credential's expiry (ledger L-1744), at the PULL or DISCARD
/// itself and not only by the watchdog's sweep, which nothing runs here. With
/// no drain, a result it holds unpulled is read through the certificate's
/// last valid millisecond, and the first PULL or DISCARD past it is refused,
/// `TokenExpired`, told the certificate expired, though the ledger still
/// holds the rows. A password that never expires is held to the certificate
/// alone, and a token good for a minute past it is held to the earlier of
/// the two; a token that expires before the certificate is told its own
/// expiry, at its own.
#[test]
fn a_pull_past_its_connections_certificate_not_after_is_refused_whatever_the_session_logged_on_with() {
    let rig = Rig::new();
    let now = |rig: &Rig| rig.clock.load(Ordering::Relaxed);
    let start = now(&rig);
    // The certificate's last valid millisecond.
    let last = start + 1_000;
    let ledger = engram_bolt::ResultLedger::with_expired_stream_drain(1 << 20, 0);
    let presenting = |credentials: &[(&str, Value)]| {
        let mut s = rig.session();
        s.set_peer_identity(Some(presented(last)));
        s.set_result_ledger(Arc::clone(&ledger));
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        let r = replies(&s.feed(&msg(0x6A, vec![map(credentials)])).expect("logon"));
        assert_eq!(r[0].0, 0x70, "logs on: {:?}", r[0].1);
        let opened = send(&mut s, 0x10, vec![Pack::Value(s_("UNWIND range(1, 10) AS i RETURN i")), map(&[]), map(&[])]);
        assert_eq!(opened[0].0, 0x70, "RUN: {opened:?}");
        s
    };
    let password =
        |who: &str| presenting(&[("scheme", s_("basic")), ("principal", s_(who)), ("credentials", s_("pw"))]);
    let token =
        |expires: u64| presenting(&[("scheme", s_("bearer")), ("credentials", s_(&format!("bob:{expires}")))]);
    // PULL or DISCARD `n` of the session's stream: every reply.
    let take = |s: &mut BoltServer, emit: bool, n: i64| {
        send(s, if emit { 0x3F } else { 0x2F }, vec![map(&[("n", Value::Int(n))])])
    };
    let mut held = [
        ("a password session's PULL", true, password("alice")),
        ("a password session's DISCARD", false, password("wendy")),
        ("the PULL of a token good past the certificate", true, token(last + 60_000)),
    ];
    let mut early = token(start + 500);
    assert_eq!(ledger.open(), 4, "a result was not held");

    // A token that expires first is refused at its own expiry, and told so,
    // the certificate still good.
    rig.advance(500);
    let refused = take(&mut early, true, -1);
    assert_eq!(refused[0].0, 0x7F, "a token's result was read past its expiry: {refused:?}");
    assert_eq!(code(&refused[0].1), "Neo.ClientError.Security.TokenExpired", "{refused:?}");
    assert_eq!(message(&refused[0].1), engram_bolt::results::EXPIRED_STREAM_RELEASED, "{refused:?}");

    // Read through the certificate's last valid millisecond.
    rig.advance(last - now(&rig));
    for (what, emit, s) in &mut held {
        let read = take(s, *emit, 1);
        let expected: &[u8] = if *emit { &[0x71, 0x70] } else { &[0x70] };
        assert_eq!(
            read.iter().map(|r| r.0).collect::<Vec<_>>(),
            expected,
            "{what} in the certificate's last valid millisecond: {read:?}"
        );
    }

    // And refused at the first millisecond past it, with the rows still held:
    // no sweep has let go of them.
    rig.advance(1);
    assert_eq!(ledger.open(), 3, "a result was let go of with no sweep");
    for (what, emit, s) in &mut held {
        let refused = take(s, *emit, -1);
        assert_eq!(
            refused[0].0, 0x7F,
            "{what} took a result past its connection's certificate's notAfter: {refused:?}"
        );
        assert_eq!(code(&refused[0].1), "Neo.ClientError.Security.TokenExpired", "{what}: {refused:?}");
        assert_eq!(
            message(&refused[0].1),
            engram_bolt::results::CERTIFICATE_EXPIRED_STREAM_RELEASED,
            "{what}: not told the certificate expired"
        );
    }
    assert_eq!(ledger.open(), 0, "a refused stream's hold was kept");
}

/// A driver whose token expired re-authenticates on the connection it has
/// (Bolt 5.1+): told `TokenExpired` at its next statement, it resets the
/// failed connection, sends LOGOFF, then LOGON with a fresh token, and the
/// statement it retries runs — as the same identity, now standing on the new
/// token.
#[test]
fn a_driver_reauthenticates_after_token_expired_on_one_connection() {
    let rig = Rig::new();
    let exp = rig.clock.load(Ordering::Relaxed) + 60_000;
    let mut s = bearer(&rig, &format!("bob:{exp}"));
    assert_eq!(rows(&s.feed(&run_msg("RETURN 1 AS n")).expect("run")), vec![vec![Value::Int(1)]]);
    rig.advance(60_000);
    let r = run(&mut s, "RETURN 1 AS n");
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.TokenExpired");
    reset(&mut s);
    assert_eq!(send(&mut s, 0x6B, vec![])[0].0, 0x70, "LOGOFF");
    assert!(!s.is_authenticated());
    let fresh = rig.clock.load(Ordering::Relaxed) + 60_000;
    let r = send(&mut s, 0x6A, vec![map(&[("scheme", s_("bearer")), ("credentials", s_(&format!("bob:{fresh}")))])]);
    assert_eq!(r[0].0, 0x70, "LOGON with a fresh token: {:?}", r[0].1);
    assert_eq!(s.principal().map(Principal::subject), Some("bob"));
    assert_eq!(s.principal().and_then(Principal::expires_at_ms), Some(fresh), "the session stands on the new token");
    let bytes = s.feed(&run_msg("RETURN 1 AS n")).expect("run");
    assert_eq!(rows(&bytes), vec![vec![Value::Int(1)]], "the retried statement: {:?}", replies(&bytes));
}

#[test]
fn a_token_longer_lived_than_the_maximum_is_refused() {
    let rig = Rig::new();
    let exp = rig.clock.load(Ordering::Relaxed) + 3_600_001;
    let mut s = rig.session();
    hello(&mut s, &[]);
    let r = replies(
        &s.feed(&msg(0x6A, vec![map(&[("scheme", s_("bearer")), ("credentials", s_(&format!("bob:{exp}")))])]))
            .expect("logon"),
    );
    assert_eq!(r[0].0, 0x7F);
}

#[test]
fn a_revoked_subject_is_refused_on_its_next_statement_and_a_catalogue_change_recompiles() {
    let rig = Rig::new();
    let mut a = ready(&rig, "alice", &[]);
    let mut b = ready(&rig, "alice", &[]);
    let mut w = ready(&rig, "wendy", &[]);
    rig.advance(10);
    {
        let mut guard = rig.policy.write().expect("lock");
        let mut next = (**guard).clone();
        next.revoke_sessions("local", "alice", rig.clock.load(Ordering::Relaxed));
        // And wendy loses her write grant in the same change.
        next.revoke(&Grant::new("writer", Effect::Allow, Action::Write, Resource::Realm(Realm(1))).expect("g"));
        *guard = Arc::new(next);
    }
    for s in [&mut a, &mut b] {
        let r = run(s, "RETURN 1");
        assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Unauthorized");
    }
    // Wendy recompiles at her next statement and is now a reader.
    assert_eq!(run(&mut w, "RETURN 1").last().map(|r| r.0), Some(0x70));
    assert_eq!(code(&run(&mut w, "CREATE (:Y)")[0].1), "Neo.ClientError.Security.Forbidden");
}

#[test]
fn a_client_without_trace_cannot_make_a_statement_slower_by_asking() {
    let rig = Rig::new();
    let q = "/* engram:trace */ RETURN 1";
    let ignored = engram_bolt::counters::TRACE_MARKER_IGNORED.load(Ordering::Relaxed);
    let mut plain = ready(&rig, "alice", &[]);
    assert_eq!(run(&mut plain, q).last().map(|r| r.0), Some(0x70), "silently ignored, not refused");
    assert!(engram_bolt::counters::TRACE_MARKER_IGNORED.load(Ordering::Relaxed) > ignored);
    let honoured = engram_bolt::counters::TRACE_MARKER_HONOURED.load(Ordering::Relaxed);
    let mut tracer = ready(&rig, "tracy", &[]);
    assert_eq!(run(&mut tracer, q).last().map(|r| r.0), Some(0x70));
    assert!(engram_bolt::counters::TRACE_MARKER_HONOURED.load(Ordering::Relaxed) > honoured);
}

/// An honoured trace marker is a privileged operation, and on the audit
/// trail as one, naming who traced: a `privileged` record whose op is
/// `TRACE`, taken before the statement runs traced. A marker ignored, and a
/// statement that carries none, record nothing. A trail that refuses the
/// record refuses the statement: nothing is traced off the record.
#[test]
fn an_honoured_trace_marker_is_audited() {
    let rig = Rig::new();
    let q = "/* engram:trace */ RETURN 1";
    let traced = || -> Vec<Option<String>> {
        rig.audit
            .0
            .lock()
            .expect("lock")
            .iter()
            .filter(|(_, _, e)| matches!(e, AuditEvent::Privileged { op, target: None } if op == "TRACE"))
            .map(|(_, who, _)| who.clone())
            .collect()
    };
    let mut plain = ready(&rig, "alice", &[]);
    assert_eq!(run(&mut plain, q).last().map(|r| r.0), Some(0x70));
    let mut tracer = ready(&rig, "tracy", &[]);
    assert_eq!(run(&mut tracer, "RETURN 1").last().map(|r| r.0), Some(0x70));
    assert!(traced().is_empty(), "an ignored marker, and a statement without one, record nothing");
    assert_eq!(run(&mut tracer, q).last().map(|r| r.0), Some(0x70));
    assert_eq!(traced(), vec![Some("tracy".to_string())], "the honoured marker is on the record, naming who traced");

    rig.audit.2.store(true, Ordering::Relaxed);
    let r = run(&mut tracer, q);
    assert_eq!(r[0].0, 0x7F, "a trace whose record is refused is not run: {r:?}");
    assert_eq!(code(&r[0].1), AUDIT_UNAVAILABLE);
    reset(&mut tracer);
    assert_eq!(run(&mut tracer, "RETURN 1").last().map(|r| r.0), Some(0x70), "a statement not traced still runs");
}

/// A server administrator traces by its role, and a deny of TRACE forbids it
/// that too: the role's tracing is an allow like any other, and a deny beats
/// every allow. `SHOW PRIVILEGES` lists a `DENY TRACE ON SERVER` as enforced,
/// so the role must not walk past it (remediation plan H3). Read from this
/// thread's trace, not the process-wide counters, which the other tests move:
/// a traced statement runs inside its own trace, so its engine work lands in
/// the caller's only when it ran untraced. The statement traced is a server
/// procedure: a server administrator's session reads no tenant's data, even
/// through a role that grants it (remediation plan M13).
#[test]
fn a_deny_of_trace_forbids_the_marker_to_a_server_administrator_too() {
    let rig = Rig::new();
    // (whether the marker was ignored, whether the statement ran untraced)
    let marker = |who: &str| {
        let mut s = ready(&rig, who, &[]);
        let (r, trace) =
            engram_observe::with_trace(|| run(&mut s, "/* engram:trace */ CALL engram.checkpoint()"));
        // It runs either way; over this rig's in-memory graph the procedure
        // then finds nothing to checkpoint, and says so.
        let ran = match r.first() {
            Some((0x70, _)) => true,
            Some((0x7F, m)) => matches!(m.get("message"), Some(Value::Str(t)) if t.contains("not served from a paged store")),
            _ => false,
        };
        assert!(ran, "{who}: the statement runs either way: {r:?}");
        let c = trace.counters();
        let n = |k: &str| c.get(k).copied().unwrap_or(0);
        (n("bolt.trace marker ignored: tracing not permitted") == 1, n("interp.statements run") > 0)
    };
    assert_eq!(marker("sadie"), (false, false), "a server administrator's marker is honoured");
    assert_eq!(
        marker("oscar"),
        (true, true),
        "a server administrator holding a role denied TRACE has its marker ignored"
    );
}

#[test]
fn a_second_tenant_cannot_read_the_first_tenants_commit_count_from_a_bookmark() {
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    let bookmark = |r: &[(u8, BTreeMap<String, Value>)]| match r.last().and_then(|x| x.1.get("bookmark")) {
        Some(Value::Str(b)) => b.clone(),
        other => panic!("no bookmark: {other:?}"),
    };
    let b1 = bookmark(&run(&mut w, "CREATE (:A)"));
    let b2 = bookmark(&run(&mut w, "CREATE (:A)"));
    assert!(b1.starts_with("eg3:") && b2.starts_with("eg3:"));
    assert_ne!(b1, b2);
    let ts = rig.graphs[&(1, 1)].now_ts().to_string();
    assert!(!b2.contains(&format!("eg:{ts}")) && !b2.ends_with(&ts), "the clock is not in the bookmark");
    // Its own realm accepts it; another realm's session refuses it.
    let begin = |s: &mut BoltServer, b: &str| {
        replies(&s.feed(&msg(0x11, vec![map(&[("bookmarks", Value::List(Arc::new(vec![s_(b)])))])])).expect("begin"))
            .remove(0)
    };
    assert_eq!(begin(&mut w, &b2).0, 0x70);
    let mut other = ready(&rig, "multi", &[("realm", Value::Int(2))]);
    let (tag, m) = begin(&mut other, &b2);
    assert_eq!(tag, 0x7F);
    assert_eq!(code(&m), "Neo.ClientError.Transaction.InvalidBookmark");
    reset(&mut other);
    let (tag, _) = begin(&mut other, "eg:12345");
    assert_eq!(tag, 0x7F, "the plain clock form is refused too");
}

/// Bookmark keys whose current generation is `current`, and whose generation
/// `unproducible` is live and cannot be produced right now: each asking for
/// it is counted. Any other generation is no live one.
struct Unproducible {
    current: Arc<engram_crypto::BookmarkCipher>,
    unproducible: KeyEpoch,
    asked: AtomicU64,
}

impl engram_bolt::BookmarkKeys for Unproducible {
    fn stamp(&self) -> u64 {
        0
    }
    fn current(&self) -> Option<Arc<engram_crypto::BookmarkCipher>> {
        Some(Arc::clone(&self.current))
    }
    fn generation(
        &self,
        epoch: KeyEpoch,
    ) -> Result<Arc<engram_crypto::BookmarkCipher>, engram_bolt::session::BookmarkKeyError> {
        if epoch == self.current.epoch() {
            return Ok(Arc::clone(&self.current));
        }
        if epoch != self.unproducible {
            return Err(engram_bolt::session::BookmarkKeyError::Unknown);
        }
        self.asked.fetch_add(1, Ordering::Relaxed);
        Err(engram_bolt::session::BookmarkKeyError::Unavailable {
            key: KeyId::new(Realm(0xFFFF_FFFD), epoch),
            cause: "pending".into(),
        })
    }
}

/// A bookmark manager sends every bookmark it holds, so a list can name one
/// of a generation the server cannot produce right now beside one that is not
/// this server's at all. Such a list is refused as invalid, wherever in it
/// that one stands: refused as transient, it was retried, and no retry can
/// make a bookmark from elsewhere open. Only a list of nothing but bookmarks
/// that may be this server's is refused as transient. However long the list,
/// a generation that cannot be produced is asked for once.
#[test]
fn a_bookmark_from_elsewhere_decides_a_list_wherever_it_stands() {
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    // The rig's bookmarks are of its key's one generation, 1.
    let older = match run(&mut w, "CREATE (:A)").last().and_then(|x| x.1.get("bookmark")) {
        Some(Value::Str(b)) => b.clone(),
        other => panic!("no bookmark: {other:?}"),
    };
    let rng = DeterministicKeyRng::from_seed(5);
    let next = Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(2)), &rng).expect("key");
    let keys = Arc::new(Unproducible {
        current: Arc::new(engram_crypto::BookmarkCipher::new(&next)),
        unproducible: KeyEpoch(1),
        asked: AtomicU64::new(0),
    });
    let mut security = (*rig.security).clone();
    security.bookmarks = Arc::new(BookmarkKey::over(Arc::clone(&keys) as Arc<dyn engram_bolt::BookmarkKeys>));
    let graphs = rig.graphs.clone();
    let resolver: Arc<GraphResolver> =
        Arc::new(move |r: Realm, n: Namespace| graphs.get(&(r.0, n.0)).cloned().ok_or(ResolveError::NotServed));
    let mut s = BoltServer::routed(resolver, Arc::clone(&rig.graphs[&(1, 1)]));
    s.set_security(Arc::new(security));
    assert_eq!(hello(&mut s, &[]).0, 0x70);
    assert_eq!(logon(&mut s, "alice", "pw").0, 0x70);

    // Another server's bookmark, of a generation this one never had.
    let elsewhere = engram_crypto::BookmarkCipher::new(
        &Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(3)), &rng).expect("key"),
    );
    let foreign = format!(
        "eg3:{}",
        elsewhere.seal(Realm(1), 5).iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let refused = |s: &mut BoltServer, list: &[String]| {
        let named = ("bookmarks", Value::List(Arc::new(list.iter().map(|b| s_(b)).collect())));
        let begun = replies(&s.feed(&chunked(0x11, vec![map(std::slice::from_ref(&named))])).expect("begin")).remove(0);
        reset(s);
        let ran = replies(
            &s.feed(&chunked(0x10, vec![Pack::Value(s_("RETURN 1")), map(&[]), map(&[named])])).expect("run"),
        )
        .remove(0);
        reset(s);
        [("BEGIN", begun), ("RUN", ran)]
    };
    let lists: [Vec<String>; 3] = [
        vec![older.clone(), foreign.clone()],
        vec![foreign.clone(), older.clone()],
        std::iter::repeat_n(older.clone(), 1_000).chain([foreign.clone()]).collect(),
    ];
    for list in &lists {
        let at = list.iter().position(|b| *b == foreign).unwrap_or(0);
        for (on, (tag, m)) in refused(&mut s, list) {
            assert_eq!(tag, 0x7F, "{on} on {} bookmarks: {m:?}", list.len());
            assert_eq!(
                code(&m),
                "Neo.ClientError.Transaction.InvalidBookmark",
                "{on}: a list of {} naming another server's bookmark at {at} was refused as transient: {m:?}",
                list.len()
            );
        }
    }
    // Once for each list it leads or stands in: never for one a bookmark
    // from elsewhere leads, and never twice for one list.
    assert_eq!(
        keys.asked.load(Ordering::Relaxed),
        4,
        "a list naming one generation that cannot be produced asked for it more than once"
    );
    // A list of nothing else is refused as transient: it may be this
    // server's, and a retry may open it.
    for (on, (tag, m)) in refused(&mut s, &vec![older.clone(); 1_000]) {
        assert_eq!(tag, 0x7F, "{on}: {m:?}");
        assert_eq!(code(&m), "Neo.TransientError.General.DatabaseUnavailable", "{on}: {m:?}");
    }
    assert_eq!(keys.asked.load(Ordering::Relaxed), 6, "a thousand bookmarks of one generation asked for it more than once");
}

/// A position handed back to the engine — a bookmark `engram.snapshot.run`
/// reads at, a change-feed cursor `db.cdc.query` resumes from — of a live
/// generation of the bookmark key that the ring cannot produce right now may
/// well be this server's: refused as transient, as a bookmark `BEGIN` or
/// `RUN` names is. Refused as not issued by this server for this graph, a
/// client drops a cursor it should retry with, and loses its place in the
/// feed. One from another server's generation is still not this server's.
#[test]
fn a_position_whose_key_cannot_be_produced_now_is_refused_as_transient() {
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    // Under the rig's key's one generation, 1.
    let older = match run(&mut w, "CREATE (:A)").last().and_then(|x| x.1.get("bookmark")) {
        Some(Value::Str(b)) => b.clone(),
        other => panic!("no bookmark: {other:?}"),
    };
    let cursor = match records(&mut w, "CALL db.cdc.current() YIELD id RETURN id").map(|mut r| r.remove(0).remove(0)) {
        Ok(Value::Str(c)) => c,
        other => panic!("no cursor: {other:?}"),
    };
    let rng = DeterministicKeyRng::from_seed(5);
    let next = Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(2)), &rng).expect("key");
    let keys = Arc::new(Unproducible {
        current: Arc::new(engram_crypto::BookmarkCipher::new(&next)),
        unproducible: KeyEpoch(1),
        asked: AtomicU64::new(0),
    });
    let mut security = (*rig.security).clone();
    security.bookmarks = Arc::new(BookmarkKey::over(Arc::clone(&keys) as Arc<dyn engram_bolt::BookmarkKeys>));
    let mut s = rig.session();
    s.set_security(Arc::new(security));
    assert_eq!(hello(&mut s, &[]).0, 0x70);
    assert_eq!(logon(&mut s, "alice", "pw").0, 0x70);
    // Another server's, of a generation this one never had.
    let elsewhere = engram_crypto::BookmarkCipher::new(
        &Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(3)), &rng).expect("key"),
    );
    let foreign = format!(
        "eg3:{}",
        elsewhere.seal(Realm(1), 5).iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let snapshot = |b: &str| format!("CALL engram.snapshot.run('{b}', 'RETURN 1 AS one') YIELD value RETURN value");
    let feed = |c: &str| format!("CALL db.cdc.query('{c}') YIELD id RETURN id");
    for q in [snapshot(&older), feed(&cursor)] {
        match records(&mut s, &q) {
            Err((code, message)) => {
                assert_eq!(code, "Neo.TransientError.General.DatabaseUnavailable", "{q}: {message}");
                assert!(message.contains("keys unavailable"), "{q}: {message}");
            }
            Ok(r) => panic!("{q} opened a position whose key cannot be produced: {r:?}"),
        }
        reset(&mut s);
    }
    assert_eq!(keys.asked.load(Ordering::Relaxed), 2, "each position asked for its generation once");
    match records(&mut s, &snapshot(&foreign)) {
        Err((_, message)) => assert!(message.contains("not issued by this server"), "{message}"),
        Ok(r) => panic!("another server's bookmark opened: {r:?}"),
    }
}

/// A position the engine could not open for want of its bookmark key's
/// generation — a bookmark `engram.snapshot.run` reads at, a cursor
/// `db.cdc.query` resumes from — is the outage a bookmark `BEGIN` names of
/// that generation is, and is reported and recorded as one: under the
/// bookmark key's realm, and on the audit trail as a key event of that
/// generation, with the reference its client was told. It was reported and
/// recorded as the session's own realm's keys being unavailable, so one
/// outage of the server's bookmark key read on the trail as an outage of the
/// keys of each tenant whose positions it refused; and the record of a
/// bookmark `BEGIN` named carried no reference.
#[test]
fn a_position_whose_key_cannot_be_produced_is_recorded_as_a_bookmark_of_it_is() {
    const BOOKMARK_REALM: Realm = Realm(0xFFFF_FFFD);
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    // Under the rig's key's one generation, 1.
    let older = match run(&mut w, "CREATE (:A)").last().and_then(|x| x.1.get("bookmark")) {
        Some(Value::Str(b)) => b.clone(),
        other => panic!("no bookmark: {other:?}"),
    };
    let cursor = match records(&mut w, "CALL db.cdc.current() YIELD id RETURN id").map(|mut r| r.remove(0).remove(0)) {
        Ok(Value::Str(c)) => c,
        other => panic!("no cursor: {other:?}"),
    };
    let rng = DeterministicKeyRng::from_seed(5);
    let next = Dek::generate(KeyId::new(BOOKMARK_REALM, KeyEpoch(2)), &rng).expect("key");
    let keys = Arc::new(Unproducible {
        current: Arc::new(engram_crypto::BookmarkCipher::new(&next)),
        unproducible: KeyEpoch(1),
        asked: AtomicU64::new(0),
    });
    // Each report is the first of its own outage, under a reference of its
    // own, so each refusal is recorded.
    let reported: Arc<Mutex<Vec<Realm>>> = Arc::default();
    let mut security = (*rig.security).clone();
    security.bookmarks = Arc::new(BookmarkKey::over(Arc::clone(&keys) as Arc<dyn engram_bolt::BookmarkKeys>));
    let r = Arc::clone(&reported);
    security.keys_unavailable = Some(Arc::new(move |realm: Realm, _: &str| {
        let mut r = r.lock().expect("reports");
        r.push(realm);
        KeysUnavailable {
            reference: [0xA0 + r.len() as u8; 6],
            first: true,
        }
    }));
    let mut s = rig.session();
    s.set_security(Arc::new(security));
    assert_eq!(hello(&mut s, &[]).0, 0x70);
    assert_eq!(logon(&mut s, "alice", "pw").0, 0x70);
    let snapshot = format!("CALL engram.snapshot.run('{older}', 'RETURN 1 AS one') YIELD value RETURN value");
    let feed = format!("CALL db.cdc.query('{cursor}') YIELD id RETURN id");
    let named = ("bookmarks", Value::List(Arc::new(vec![s_(&older)])));
    for on in ["engram.snapshot.run", "db.cdc.query", "BEGIN"] {
        let outcome = match on {
            "engram.snapshot.run" => records(&mut s, &snapshot).map(|r| format!("{r:?}")),
            "db.cdc.query" => records(&mut s, &feed).map(|r| format!("{r:?}")),
            _ => match replies(&s.feed(&chunked(0x11, vec![map(std::slice::from_ref(&named))])).expect("begin")).remove(0)
            {
                (0x7F, m) => Err((code(&m), match m.get("message") {
                    Some(Value::Str(t)) => t.clone(),
                    _ => String::new(),
                })),
                other => Ok(format!("{other:?}")),
            },
        };
        let told = match outcome {
            Err((code, message)) => {
                assert_eq!(code, "Neo.TransientError.General.DatabaseUnavailable", "{on}: {message}");
                message
            }
            Ok(r) => panic!("{on} opened a position whose key cannot be produced: {r}"),
        };
        reset(&mut s);
        let reports = reported.lock().expect("reports").clone();
        assert_eq!(
            reports.last(),
            Some(&BOOKMARK_REALM),
            "{on}: the bookmark key's outage was reported under realm {:?}, not the bookmark key's: {reports:?}",
            reports.last()
        );
        let reference = [0xA0 + reports.len() as u8; 6];
        let hex: String = reference.iter().map(|b| format!("{b:02x}")).collect();
        assert!(told.contains(&format!("keys unavailable (reference {hex})")), "{on}: {told}");
        let recorded = rig.audit.0.lock().expect("records").last().map(|(_, _, e)| e.clone());
        assert!(
            matches!(
                &recorded,
                Some(AuditEvent::Key { op, key_realm: BOOKMARK_REALM, epoch: 1, reference: Some(r), .. })
                    if op == "unavailable" && *r == reference
            ),
            "{on}: the refusal is not on the record as an outage of generation 1 of the bookmark key, under the \
             reference its client was told: {recorded:?}"
        );
    }
}

#[test]
fn logoff_then_logon_binds_the_next_principal_afresh() {
    let rig = Rig::new();
    let mut s = ready(&rig, "wendy", &[]);
    assert_eq!(run(&mut s, "CREATE (:Z)").last().map(|r| r.0), Some(0x70));
    let r = replies(&s.feed(&msg(0x6B, vec![])).expect("logoff"));
    assert_eq!(r[0].0, 0x70);
    assert!(!s.is_authenticated());
    let (tag, _) = logon(&mut s, "alice", "pw");
    assert_eq!(tag, 0x70);
    assert_eq!(s.principal().map(Principal::subject), Some("alice"));
    assert_eq!(
        code(&run(&mut s, "CREATE (:Z)")[0].1),
        "Neo.ClientError.Security.Forbidden",
        "the new principal's policy, not the old one's"
    );
}

/// A pooled connection that opened a point-in-time view (`BEGIN
/// {engram.asOf}`), logged off and logged on as someone else ran the next
/// principal's statements against the previous one's view: RESET dropped
/// the view, LOGOFF did not, and a statement reads through the view before
/// the transaction or the graph its session holds. The next principal was
/// shown the graph as it stood at a point it was never given, and none of
/// its own statements could write.
#[test]
fn a_point_in_time_view_does_not_survive_logoff() {
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    let bm = last_bookmark(&run(&mut w, "CREATE (:Doc {v: 1})"));
    run(&mut w, "CREATE (:Doc {v: 2})");
    let meta = Value::Map([("engram.asOf".to_string(), s_(&bm))].into_iter().collect());
    let r = replies(&w.feed(&msg(0x11, vec![map(&[("tx_metadata", meta)])])).expect("begin"));
    assert_eq!(r[0].0, 0x70, "BEGIN at wendy's first bookmark: {r:?}");
    assert_eq!(records(&mut w, "MATCH (d:Doc) RETURN count(d) AS n"), Ok(vec![vec![Value::Int(1)]]));
    assert_eq!(replies(&w.feed(&msg(0x6B, vec![])).expect("logoff"))[0].0, 0x70, "LOGOFF");
    assert_eq!(logon(&mut w, "alice", "pw").0, 0x70, "LOGON as alice");
    assert_eq!(
        records(&mut w, "MATCH (d:Doc) RETURN count(d) AS n"),
        Ok(vec![vec![Value::Int(2)]]),
        "the next principal read through the previous principal's point-in-time view"
    );
}

#[test]
fn nothing_is_granted_or_told_off_the_record() {
    let rig = Rig::new();
    // A session that authenticated while the trail had room.
    let mut bound = ready(&rig, "alice", &[]);
    rig.audit.1.store(true, Ordering::Relaxed);
    // The trail is full: a LOGON is refused before any credential is
    // evaluated, so a guess made now is not a guess anybody can later miss.
    let mut s = rig.session();
    hello(&mut s, &[]);
    let (tag, m) = logon(&mut s, "alice", "wrong");
    assert_eq!(tag, 0x7F);
    assert_eq!(code(&m), AUDIT_UNAVAILABLE);
    assert!(s.take_audit_tickets().is_empty());
    assert!(!s.is_authenticated());
    // And the authenticated session's next statement is refused, transiently —
    // a driver retries — never parked waiting for room.
    let r = run(&mut bound, "RETURN 1");
    assert_eq!(r[0].0, 0x7F);
    assert_eq!(code(&r[0].1), AUDIT_UNAVAILABLE);
    reset(&mut bound);
    // Once the trail drains, the same session carries on.
    rig.audit.1.store(false, Ordering::Relaxed);
    assert_eq!(run(&mut bound, "RETURN 1").last().map(|m| m.0), Some(0x70));
    assert_eq!(
        rig.audit.0.lock().expect("lock").iter().filter(|(_, _, e)| matches!(e, AuditEvent::AuthFailed { .. })).count(),
        0,
        "the refused attempt was never evaluated, so there is nothing to record"
    );
}

#[test]
fn a_record_refused_after_the_check_turns_a_success_into_audit_unavailable() {
    let rig = Rig::new();
    let mut sec = SessionSecurity::clone(&rig.security);
    sec.audit = Arc::new(RefusesRecords);
    let sec = Arc::new(sec);
    for (who, pw) in [("alice", "pw"), ("alice", "wrong")] {
        let mut s = rig.session();
        s.set_security(Arc::clone(&sec));
        hello(&mut s, &[]);
        let (tag, m) = logon(&mut s, who, pw);
        assert_eq!(tag, 0x7F, "{who}/{pw}: nothing is granted off the record");
        assert_eq!(code(&m), AUDIT_UNAVAILABLE, "{who}/{pw}: nor is the outcome told");
        assert!(!s.is_authenticated());
    }
}

// ─── Hostile input (security milestone §10) ─────────────────────────────────

/// A message split into chunks of at most 65,535 bytes, as a driver sends a
/// large one.
fn chunked(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = Vec::new();
    for c in payload.chunks(0xFFFF) {
        out.extend_from_slice(&(c.len() as u16).to_be_bytes());
        out.extend_from_slice(c);
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// Counts what reaches the authenticator it wraps.
struct Counting(Arc<dyn Authenticator>, AtomicU64);

impl Authenticator for Counting {
    fn accepts(&self, c: &Credentials<'_>) -> bool {
        self.0.accepts(c)
    }
    fn authenticate(&self, c: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
        self.1.fetch_add(1, Ordering::Relaxed);
        self.0.authenticate(c, now_ms)
    }
}

/// A mebibyte is past the cap on a message before authentication (M6), so
/// the wire refuses it while it is still arriving and nothing decodes it. A
/// credential past its own size limit inside a message the wire takes is
/// refused unread, with one message for every cause, and recorded.
#[test]
fn a_one_mebibyte_logon_credential_is_refused_before_any_authenticator_reads_it() {
    let rig = Rig::new();
    let counting = Arc::new(Counting(Arc::clone(&rig.security.authenticator), AtomicU64::new(0)));
    let mut sec = SessionSecurity::clone(&rig.security);
    sec.authenticator = Arc::clone(&counting) as Arc<dyn Authenticator>;
    let sec = Arc::new(sec);
    let huge = "a".repeat(1 << 20);
    for (scheme, principal, credentials) in [("bearer", "", huge.as_str()), ("basic", huge.as_str(), "pw")] {
        let mut s = rig.session();
        s.set_security(Arc::clone(&sec));
        hello(&mut s, &[]);
        let e = s
            .feed(&chunked(
                0x6A,
                vec![map(&[("scheme", s_(scheme)), ("principal", s_(principal)), ("credentials", s_(credentials))])],
            ))
            .expect_err("a mebibyte LOGON was read before authentication");
        assert!(e.to_string().contains("before authentication"), "{scheme}: {e}");
    }
    let long = "a".repeat(2 * engram_bolt::MAX_CREDENTIAL_BYTES);
    for (scheme, principal, credentials) in [("bearer", "", long.as_str()), ("basic", long.as_str(), "pw")] {
        let mut s = rig.session();
        s.set_security(Arc::clone(&sec));
        hello(&mut s, &[]);
        let r = replies(
            &s.feed(&chunked(
                0x6A,
                vec![map(&[("scheme", s_(scheme)), ("principal", s_(principal)), ("credentials", s_(credentials))])],
            ))
            .expect("logon"),
        );
        assert_eq!(r[0].0, 0x7F, "{scheme}");
        assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Unauthorized", "{scheme}");
        assert_eq!(r[0].1.get("message"), Some(&s_("authentication failed")), "one message for every cause");
        assert_eq!(s.take_audit_tickets().len(), 1, "{scheme}: the refusal is recorded");
    }
    assert_eq!(counting.1.load(Ordering::Relaxed), 0, "an authenticator read an oversized credential");
    // A credential of ordinary size still reaches it.
    let mut s = rig.session();
    s.set_security(Arc::clone(&sec));
    hello(&mut s, &[]);
    assert_eq!(logon(&mut s, "alice", "pw").0, 0x70);
    assert_eq!(counting.1.load(Ordering::Relaxed), 1);
}

/// Two thousand extras — about as many as a message before authentication
/// may carry (M6), each a key and a value — and HELLO's reply does not grow.
#[test]
fn a_two_thousand_key_hello_is_answered_and_nothing_of_it_is_echoed() {
    let rig = Rig::new();
    let mut s = rig.session();
    s.feed(&V54).expect("handshake");
    let extras: BTreeMap<String, Value> = (0..2_000).map(|i| (format!("k{i}"), Value::Int(i))).collect();
    let r = replies(&s.feed(&chunked(0x01, vec![Pack::Value(Value::Map(extras))])).expect("hello"));
    assert_eq!(r[0].0, 0x70);
    assert!(r[0].1.len() < 8, "HELLO's reply grew with its input: {} keys", r[0].1.len());
    assert!(r[0].1.keys().all(|k| !k.starts_with('k')), "an extra was echoed");
    assert_eq!(logon(&mut s, "alice", "pw").0, 0x70, "the session is unharmed");
}

#[test]
fn a_logon_logoff_storm_leaves_nothing_of_any_principal_behind() {
    let rig = Rig::new();
    let mut s = rig.session();
    hello(&mut s, &[]);
    for i in 0..500 {
        let who = if i % 2 == 0 { "alice" } else { "wendy" };
        let (tag, m) = logon(&mut s, who, "pw");
        assert_eq!(tag, 0x70, "cycle {i}: {m:?}");
        // A result left unpulled, for the next principal to try to take.
        let r = replies(&s.feed(&msg(0x10, vec![Pack::Value(s_("RETURN 1")), map(&[]), map(&[])])).expect("run"));
        assert_eq!(r[0].0, 0x70);
        let r = replies(&s.feed(&msg(0x6B, vec![])).expect("logoff"));
        assert_eq!(r[0].0, 0x70);
        assert!(!s.is_authenticated());
        // The server drains these after every feed; so does this loop.
        let _ = s.take_audit_tickets();
    }
    assert_eq!(logon(&mut s, "alice", "pw").0, 0x70);
    let r = replies(&s.feed(&msg(0x3F, vec![map(&[("n", Value::Int(-1))])])).expect("pull"));
    assert_eq!(r[0].0, 0x7F, "a result from before the last LOGOFF was pulled");
    let succeeded = rig
        .audit
        .0
        .lock()
        .expect("lock")
        .iter()
        .filter(|(_, _, e)| matches!(e, AuditEvent::AuthSucceeded { .. }))
        .count();
    assert_eq!(succeeded, 501, "every login is on the record");
}

/// A key the engine cannot produce inside a statement — here the realm's
/// first, its key table unreadable — is refused as one at the boundary is:
/// `DatabaseUnavailable`, "keys unavailable" and the reference the server's
/// hook gave for the cause, which the client never sees. The refusal that
/// opened the reference is on the audit trail, and one told a reference
/// already given is not. Without a hook the session says only that the keys
/// are unavailable: nothing of the cause, whoever embeds it.
#[test]
fn a_key_unavailable_inside_a_statement_is_refused_by_reference_alone() {
    let rig = Rig::new();
    let rng = Arc::new(DeterministicKeyRng::from_seed(9));
    let table = Arc::new(MemoryKeyTable::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [3; 32])], rng.clone())),
        table.clone(),
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(ring, Arc::new(|| 1)));
    let graph = Arc::new(Graph::new(store, Realm(1), Namespace(1)));
    let session = |security: SessionSecurity| {
        let g = Arc::clone(&graph);
        let resolver: Arc<GraphResolver> = Arc::new(move |_: Realm, _: Namespace| Ok(Arc::clone(&g)));
        let mut s = BoltServer::routed(resolver, Arc::clone(&graph));
        s.set_security(Arc::new(security));
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        assert_eq!(logon(&mut s, "wendy", "pw").0, 0x70);
        s
    };
    let causes = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&causes);
    let mut hooked = SessionSecurity::clone(&rig.security);
    hooked.keys_unavailable = Some(Arc::new(move |realm: Realm, cause: &str| {
        let mut seen = seen.lock().expect("lock");
        seen.push((realm, cause.to_string()));
        KeysUnavailable {
            reference: [0xab; 6],
            first: seen.len() == 1,
        }
    }));
    let mut s = session(hooked);
    table.set_offline(true);
    for _ in 0..2 {
        let r = run(&mut s, "CREATE (:Kept {v: 1})");
        assert_eq!(code(&r[0].1), "Neo.TransientError.General.DatabaseUnavailable");
        assert_eq!(
            r[0].1.get("message"),
            Some(&s_("keys unavailable (reference abababababab); retry, or quote the reference to the operator"))
        );
        reset(&mut s);
    }
    let seen = causes.lock().expect("lock").clone();
    assert_eq!(seen.len(), 2, "the hook hears every refusal");
    assert!(
        seen.iter().all(|(realm, cause)| *realm == Realm(1) && cause.contains("the key table is offline")),
        "the hook is told the cause: {seen:?}"
    );
    let audited = rig
        .audit
        .0
        .lock()
        .expect("lock")
        .iter()
        .filter(|(_, who, e)| {
            who.as_deref() == Some("wendy")
                && matches!(e, AuditEvent::Key { op, key_realm, .. } if op == "unavailable" && *key_realm == Realm(1))
        })
        .count();
    assert_eq!(audited, 1, "the refusal that opened the reference is on the record, once");

    let mut bare = SessionSecurity::clone(&rig.security);
    bare.keys_unavailable = None;
    let mut s = session(bare);
    let r = run(&mut s, "CREATE (:Kept {v: 1})");
    assert_eq!(code(&r[0].1), "Neo.TransientError.General.DatabaseUnavailable");
    assert_eq!(r[0].1.get("message"), Some(&s_("keys unavailable; retry")));
}

/// A HINTED STATEMENT WHOSE KEYS ARE UNAVAILABLE IS REFUSED BY REFERENCE
/// ALONE, as an unhinted one is (L-2124's re-review). A statement's planner
/// hints are looked up before it runs, under its key view, which resolves its
/// keys first: the lookup's refusal was answered non-retryably, as
/// `ExecutionFailed`, with the custodian's own answer in its message, the
/// hook not called and nothing on the record, where the same outage met by
/// the statement's run is `DatabaseUnavailable` by reference. The
/// application's index-hinted reads would have told every client the key
/// manager's error during an outage, and no driver would have retried them.
/// Now the lookup's refusal is answered as the run's is: by reference, the
/// cause to the hook, the first refusal on the record.
#[test]
fn a_hinted_statement_whose_keys_are_unavailable_is_refused_by_reference_alone() {
    let rig = Rig::new();
    let rng = Arc::new(DeterministicKeyRng::from_seed(9));
    let table = Arc::new(MemoryKeyTable::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [3; 32])], rng.clone())),
        table.clone(),
        rng.clone(),
        KeyRingConfig::default(),
    ));
    // Realm 1's keys at a key manager in another process: a statement
    // resolves them at its start, under its key view, before any read.
    let custodian = Arc::new(RemoteCounting {
        inner: LocalCustodian::new(vec![(1, [8; 32])], rng),
        unwraps: AtomicU64::new(0),
    });
    ring.register(Arc::clone(&custodian) as Arc<dyn engram_crypto::Custodian>);
    ring.bind_realm(Realm(1), Arc::clone(&custodian) as Arc<dyn engram_crypto::Custodian>);
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let graph = Arc::new(Graph::new(store, Realm(1), Namespace(1)));
    for q in ["CREATE INDEX kept_v FOR (n:Kept) ON (n.v)", "CREATE (:Kept {v: 1})"] {
        let stmt = engram_cypher::parse_any(q).expect("parse");
        engram_graph::run_stmt(&graph, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    }
    let causes = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&causes);
    let mut hooked = SessionSecurity::clone(&rig.security);
    hooked.keys_unavailable = Some(Arc::new(move |realm: Realm, cause: &str| {
        let mut seen = seen.lock().expect("lock");
        seen.push((realm, cause.to_string()));
        KeysUnavailable {
            reference: [0xcd; 6],
            first: seen.len() == 1,
        }
    }));
    let g = Arc::clone(&graph);
    let resolver: Arc<GraphResolver> = Arc::new(move |_: Realm, _: Namespace| Ok(Arc::clone(&g)));
    let mut s = BoltServer::routed(resolver, Arc::clone(&graph));
    s.set_security(Arc::new(hooked));
    assert_eq!(hello(&mut s, &[]).0, 0x70);
    assert_eq!(logon(&mut s, "wendy", "pw").0, 0x70);
    // The ring gives the realm's keys up, and the key table cannot be read.
    ring.evict(Realm(1));
    table.set_offline(true);
    for q in [
        "MATCH (n:Kept) USING INDEX n:Kept(v) RETURN n",
        "MATCH (n:Kept) USING INDEX n:Kept(v) WHERE n.v = 1 RETURN n.v AS v",
    ] {
        let r = run(&mut s, q);
        assert_eq!(code(&r[0].1), "Neo.TransientError.General.DatabaseUnavailable", "`{q}`: {:?}", r[0].1);
        let told = match r[0].1.get("message") {
            Some(Value::Str(m)) => m.clone(),
            other => panic!("`{q}`: no message: {other:?}"),
        };
        assert_eq!(told, "keys unavailable (reference cdcdcdcdcdcd); retry, or quote the reference to the operator");
        assert!(!told.contains("offline") && !told.contains("key table"), "`{q}` was told the custodian's answer: {told}");
        reset(&mut s);
    }
    let seen = causes.lock().expect("lock").clone();
    assert_eq!(seen.len(), 2, "the hook hears every refusal: {seen:?}");
    assert!(
        seen.iter().all(|(realm, cause)| *realm == Realm(1) && cause.contains("the key table is offline")),
        "the hook is told the cause: {seen:?}"
    );
    let audited = rig
        .audit
        .0
        .lock()
        .expect("lock")
        .iter()
        .filter(|(_, who, e)| {
            who.as_deref() == Some("wendy")
                && matches!(e, AuditEvent::Key { op, key_realm, .. } if op == "unavailable" && *key_realm == Realm(1))
        })
        .count();
    assert_eq!(audited, 1, "the refusal that opened the reference is on the record, once");
}

/// A refusal for unavailable keys is on the record with the reference its
/// client was told (remediation plan M36), refused at the statement boundary
/// or inside the statement alike: an operator handed the reference a client
/// quoted finds the refusal on the trail, filed under the realm whose keys
/// they were, as well as the log line the server wrote under it. The record
/// carries the reference alone, never the custodian's answer.
#[test]
fn a_keys_unavailable_refusal_is_audited_with_its_reference() {
    let rig = Rig::new();
    let refusals = |reference: [u8; 6]| -> Vec<(Option<String>, AuditEvent)> {
        rig.audit
            .0
            .lock()
            .expect("lock")
            .iter()
            .filter(|(_, _, e)| matches!(e, AuditEvent::Key { op, .. } if op == "unavailable"))
            .filter(|(_, _, e)| matches!(e, AuditEvent::Key { reference: r, .. } if *r == Some(reference)))
            .map(|(_, who, e)| (who.clone(), e.clone()))
            .collect()
    };

    // At the boundary: the realm's keys did not resolve before the statement.
    let mut boundary = SessionSecurity::clone(&rig.security);
    boundary.prepare = Some(Arc::new(|_: Realm| {
        Err(KeysUnavailable {
            reference: [0x12; 6],
            first: true,
        })
    }));
    let mut s = rig.session();
    s.set_security(Arc::new(boundary));
    assert_eq!(hello(&mut s, &[]).0, 0x70);
    assert_eq!(logon(&mut s, "wendy", "pw").0, 0x70);
    let r = run(&mut s, "MATCH (n) RETURN count(n)");
    assert_eq!(
        r[0].1.get("message"),
        Some(&s_("keys unavailable (reference 121212121212); retry, or quote the reference to the operator"))
    );
    let at_boundary = refusals([0x12; 6]);
    assert_eq!(at_boundary.len(), 1, "the refusal at the boundary is on the record with its reference: {at_boundary:?}");

    // Inside: a key the engine could not produce once the statement ran.
    let rng = Arc::new(DeterministicKeyRng::from_seed(9));
    let table = Arc::new(MemoryKeyTable::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [3; 32])], rng.clone())),
        table.clone(),
        rng,
        KeyRingConfig::default(),
    ));
    let graph = Arc::new(Graph::new(Store::with_at_rest(AtRest::new(ring, Arc::new(|| 1))), Realm(1), Namespace(1)));
    let g = Arc::clone(&graph);
    let resolver: Arc<GraphResolver> = Arc::new(move |_: Realm, _: Namespace| Ok(Arc::clone(&g)));
    let mut inside = SessionSecurity::clone(&rig.security);
    inside.keys_unavailable = Some(Arc::new(|_: Realm, _: &str| KeysUnavailable {
        reference: [0xab; 6],
        first: true,
    }));
    let mut s = BoltServer::routed(resolver, Arc::clone(&graph));
    s.set_security(Arc::new(inside));
    assert_eq!(hello(&mut s, &[]).0, 0x70);
    assert_eq!(logon(&mut s, "wendy", "pw").0, 0x70);
    table.set_offline(true);
    let r = run(&mut s, "CREATE (:Kept {v: 1})");
    assert_eq!(code(&r[0].1), "Neo.TransientError.General.DatabaseUnavailable");
    let inside = refusals([0xab; 6]);
    assert_eq!(inside.len(), 1, "the refusal inside the statement is on the record with its reference: {inside:?}");

    for (who, e) in at_boundary.iter().chain(&inside) {
        assert_eq!(who.as_deref(), Some("wendy"), "acted by the refused session's principal");
        assert!(
            matches!(e, AuditEvent::Key { key_realm: Realm(1), namespace: None, column_key: None, .. }),
            "filed under the realm whose keys they were: {e:?}"
        );
    }
}

/// A read that finds its value's key gone from the ring and its custodian not
/// answering (remediation plan M26) fails its statement the way a key the
/// engine cannot produce anywhere else inside one does —
/// `DatabaseUnavailable` and the reference the server's hook gave — never a
/// panic, and never the statement answered with the value missing. The
/// session, and the process, go on: once the custodian answers, the same
/// statement answers in full on the same session.
#[test]
fn an_unavailable_custodian_fails_the_statement_not_the_process() {
    let rig = Rig::new();
    let rng = Arc::new(DeterministicKeyRng::from_seed(11));
    let table = Arc::new(MemoryKeyTable::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
        table.clone(),
        rng,
        KeyRingConfig::default(),
    ));
    let dir = std::env::temp_dir().join(format!("engram-m26-custodian-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let writer = Graph::new(store.clone(), Realm(1), Namespace(1));
    for i in 0..20 {
        let q = engram_cypher::parse_statement(&format!("CREATE (:Kept {{v: {i}}})")).expect("parse");
        engram_graph::run_query(&writer, &q, BTreeMap::new()).expect("create");
    }
    // To disk behind a small cache: the values are sealed at rest in blocks,
    // and a read opens the one it takes with its realm's key.
    store.into_paged(&dir, 64 << 10).expect("into paged");
    // Opened afresh, so nothing of the values is held above the store.
    let graph = Arc::new(Graph::new(store, Realm(1), Namespace(1)));
    let g = Arc::clone(&graph);
    let resolver: Arc<GraphResolver> = Arc::new(move |_: Realm, _: Namespace| Ok(Arc::clone(&g)));
    let mut s = BoltServer::routed(resolver, Arc::clone(&graph));
    let causes = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&causes);
    let mut hooked = SessionSecurity::clone(&rig.security);
    hooked.keys_unavailable = Some(Arc::new(move |realm: Realm, cause: &str| {
        let mut seen = seen.lock().expect("lock");
        seen.push((realm, cause.to_string()));
        KeysUnavailable {
            reference: [0xcd; 6],
            first: seen.len() == 1,
        }
    }));
    s.set_security(Arc::new(hooked));
    assert_eq!(hello(&mut s, &[]).0, 0x70);
    assert_eq!(logon(&mut s, "wendy", "pw").0, 0x70);
    // A statement over keys alone, while the key is resident: it names the
    // label, and reads no value.
    let r = run(&mut s, "MATCH (n:Kept) RETURN count(n) AS c");
    assert_eq!(r[0].0, 0x70, "{r:?}");

    // The key leaves the ring, and its custodian stops answering.
    ring.evict(Realm(1));
    table.set_offline(true);
    let r = run(&mut s, "MATCH (n:Kept) RETURN n.v AS v ORDER BY v");
    assert_eq!(r[0].0, 0x7F, "a statement whose key is unavailable was answered: {r:?}");
    assert_eq!(code(&r[0].1), "Neo.TransientError.General.DatabaseUnavailable");
    assert_eq!(
        r[0].1.get("message"),
        Some(&s_("keys unavailable (reference cdcdcdcdcdcd); retry, or quote the reference to the operator"))
    );
    assert!(r.iter().all(|(tag, _)| *tag != 0x71), "a row was streamed from a refused read: {r:?}");
    let seen = causes.lock().expect("lock").clone();
    assert_eq!(seen.len(), 1, "the hook hears the refusal: {seen:?}");
    assert!(
        seen[0].0 == Realm(1) && seen[0].1.contains("the key table is offline"),
        "the hook is told the cause: {seen:?}"
    );
    reset(&mut s);

    // The custodian answers again: the same session reads every value.
    table.set_offline(false);
    let r = run(&mut s, "MATCH (n:Kept) RETURN n.v AS v ORDER BY v");
    assert_eq!(r[0].0, 0x70, "{r:?}");
    assert_eq!(r.iter().filter(|(tag, _)| *tag == 0x71).count(), 20, "every value is read: {r:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A point-in-time transaction's view is taken again under the live column
/// catalogue when the catalogue moves under it — a property encrypted after
/// the transaction began. Taken again while the realm's key is out of the
/// ring and its key table does not answer, the transaction's statement is
/// refused as any statement whose key the engine cannot produce is:
/// `DatabaseUnavailable`, "keys unavailable" and the reference the server's
/// hook gave for the cause, never the cause itself, which names the key
/// table and what it said. Once the table answers, the same transaction
/// reads every value. Taking the view again reads no key, so the refusal is
/// the statement's own, met as it starts or as it reads: this pins the whole
/// path, not the view's refusal alone.
#[test]
fn a_point_in_time_view_taken_again_while_its_custodian_is_down_names_no_custodian_path() {
    let rig = Rig::new();
    let rng = Arc::new(DeterministicKeyRng::from_seed(14));
    let table = Arc::new(MemoryKeyTable::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng.clone())),
        table.clone(),
        rng,
        KeyRingConfig::default(),
    ));
    let dir = std::env::temp_dir().join(format!("engram-asof-custodian-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let writer = Graph::new(store.clone(), Realm(1), Namespace(1));
    for i in 0..20 {
        let q = engram_cypher::parse_statement(&format!("CREATE (:Kept {{v: {i}}})")).expect("parse");
        engram_graph::run_query(&writer, &q, BTreeMap::new()).expect("create");
    }
    // To disk behind a small cache, so a read opens its values with the
    // realm's key; opened afresh, so nothing of them is held above the store.
    store.into_paged(&dir, 64 << 10).expect("into paged");
    let graph = Arc::new(Graph::new(store, Realm(1), Namespace(1)));
    let g = Arc::clone(&graph);
    let resolver: Arc<GraphResolver> = Arc::new(move |_: Realm, _: Namespace| Ok(Arc::clone(&g)));
    let mut s = BoltServer::routed(resolver, Arc::clone(&graph));
    let causes = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&causes);
    let mut hooked = SessionSecurity::clone(&rig.security);
    hooked.keys_unavailable = Some(Arc::new(move |realm: Realm, cause: &str| {
        let mut seen = seen.lock().expect("lock");
        seen.push((realm, cause.to_string()));
        KeysUnavailable {
            reference: [0xef; 6],
            first: seen.len() == 1,
        }
    }));
    s.set_security(Arc::new(hooked));
    assert_eq!(hello(&mut s, &[]).0, 0x70);
    assert_eq!(logon(&mut s, "wendy", "pw").0, 0x70);
    let bm = last_bookmark(&run(&mut s, "CREATE (:Marker {v: 0})"));
    let begun = replies(
        &s.feed(&msg(0x11, vec![map(&[("engram.asOf", s_(&bm))])])).expect("begin"),
    )
    .remove(0);
    assert_eq!(begun.0, 0x70, "BEGIN at the bookmark: {begun:?}");
    // A statement over keys alone, while the key is resident: it names the
    // label, and reads no value.
    assert_eq!(records(&mut s, "MATCH (n:Kept) RETURN count(n) AS c"), Ok(vec![vec![Value::Int(20)]]));

    // The catalogue moves under the transaction, the key leaves the ring,
    // and the table stops answering.
    let k = ring.create_column_key(Realm(1), 1).expect("column key");
    let mut cat = graph.column_catalog();
    cat.columns.insert(
        "secret".into(),
        engram_graph::ColumnDef {
            mode: engram_crypto::column::Mode::Randomized,
            keys: vec![k],
            audit_reads: false,
            state: engram_graph::ColumnPhase::Active,
        },
    );
    graph.set_columns(cat).expect("the catalogue moves");
    ring.evict(Realm(1));
    table.set_offline(true);
    let (told, trace) = engram_observe::with_trace(|| records(&mut s, "MATCH (n:Kept) RETURN n.v AS v ORDER BY v"));
    assert_eq!(
        trace.counters().get("graph.point-in-time view taken again under a moved column catalogue").copied(),
        Some(1),
        "the view was taken again under the moved catalogue"
    );
    let (code, message) = told.expect_err("a statement whose key is unavailable was answered");
    assert_eq!(code, "Neo.TransientError.General.DatabaseUnavailable", "{message}");
    assert_eq!(
        message, "keys unavailable (reference efefefefefef); retry, or quote the reference to the operator",
        "the client is told the reference alone"
    );
    let seen = causes.lock().expect("lock").clone();
    assert!(
        !seen.is_empty() && seen.iter().all(|(realm, cause)| *realm == Realm(1) && cause.contains("the key table is offline")),
        "the hook is told the cause: {seen:?}"
    );
    reset(&mut s);

    // The table answers again: a transaction at the same point reads every
    // value, under the moved catalogue.
    table.set_offline(false);
    let begun = replies(
        &s.feed(&msg(0x11, vec![map(&[("engram.asOf", s_(&bm))])])).expect("begin"),
    )
    .remove(0);
    assert_eq!(begun.0, 0x70, "BEGIN at the bookmark again: {begun:?}");
    match records(&mut s, "MATCH (n:Kept) RETURN n.v AS v ORDER BY v") {
        Ok(rows) => assert_eq!(rows.len(), 20, "every value is read: {rows:?}"),
        Err(e) => panic!("the transaction did not read once its key table answered: {e:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A key manager in another process, simulated: the keystore's custodian
/// under a name of its own, saying an unwrap is a round trip, and counting
/// its unwraps.
struct RemoteCounting {
    inner: LocalCustodian,
    unwraps: AtomicU64,
}

impl engram_crypto::Custodian for RemoteCounting {
    fn name(&self) -> &str {
        "remote:counting"
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn is_remote(&self) -> bool {
        true
    }
    fn wrap(&self, id: KeyId, m: &engram_crypto::KeyMaterial) -> Result<engram_crypto::WrappedKey, engram_crypto::KeyError> {
        let mut w = self.inner.wrap(id, m)?;
        w.custodian = self.name().to_string();
        Ok(w)
    }
    fn unwrap(
        &self,
        id: KeyId,
        w: &engram_crypto::WrappedKey,
    ) -> Result<engram_crypto::KeyMaterial, engram_crypto::KeyError> {
        self.unwraps.fetch_add(1, Ordering::SeqCst);
        self.inner.unwrap(id, w)
    }
}

/// Under a remote key manager a session's statement resolves its keys when
/// it starts, before it touches the store (remediation plan M26): a key the
/// ring gave up between two statements is unwrapped there, and the
/// statement answers in full. Inside it nothing is asked of the custodian —
/// a key missed there is refused as pending — so without the start's
/// resolution the same read fails as keys unavailable.
#[test]
fn a_sessions_statement_resolves_its_remote_keys_when_it_starts() {
    let rig = Rig::new();
    let rng = Arc::new(DeterministicKeyRng::from_seed(12));
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng.clone(),
        KeyRingConfig::default(),
    ));
    let custodian = Arc::new(RemoteCounting {
        inner: LocalCustodian::new(vec![(1, [8; 32])], rng),
        unwraps: AtomicU64::new(0),
    });
    ring.register(Arc::clone(&custodian) as Arc<dyn engram_crypto::Custodian>);
    ring.bind_realm(Realm(1), Arc::clone(&custodian) as Arc<dyn engram_crypto::Custodian>);
    let dir = std::env::temp_dir().join(format!("engram-m26-resolve-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let writer = Graph::new(store.clone(), Realm(1), Namespace(1));
    for i in 0..20 {
        let q = engram_cypher::parse_statement(&format!("CREATE (:Kept {{v: {i}}})")).expect("parse");
        engram_graph::run_query(&writer, &q, BTreeMap::new()).expect("create");
    }
    store.into_paged(&dir, 64 << 10).expect("into paged");
    let graph = Arc::new(Graph::new(store, Realm(1), Namespace(1)));
    let g = Arc::clone(&graph);
    let resolver: Arc<GraphResolver> = Arc::new(move |_: Realm, _: Namespace| Ok(Arc::clone(&g)));
    let mut s = BoltServer::routed(resolver, Arc::clone(&graph));
    s.set_security(Arc::clone(&rig.security));
    assert_eq!(hello(&mut s, &[]).0, 0x70);
    assert_eq!(logon(&mut s, "wendy", "pw").0, 0x70);
    for round in 0..2 {
        // The ring gives the realm's keys up between statements.
        ring.evict(Realm(1));
        let before = custodian.unwraps.load(Ordering::SeqCst);
        let r = run(&mut s, "MATCH (n:Kept) RETURN n.v AS v ORDER BY v");
        assert_eq!(r[0].0, 0x70, "round {round}: a statement whose keys the ring had given up was refused: {r:?}");
        assert_eq!(r.iter().filter(|(tag, _)| *tag == 0x71).count(), 20, "every value is read: {r:?}");
        assert!(
            custodian.unwraps.load(Ordering::SeqCst) > before,
            "round {round}: the keys were unwrapped at the statement's start"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A commit seals what it publishes, and under a remote key manager the keys
/// it seals under are resolved when the commit starts, as a statement's are
/// (remediation plan M26). A rotation between a transaction's statement and
/// its COMMIT leaves the new generation in no cache — a rotation makes a key
/// without holding it, and nothing inside a statement or a commit fetches
/// one — so a commit that did not resolve its keys first was refused as keys
/// unavailable. It answers, every write sealed under the new generation, and
/// the custodian is asked at the commit's start.
#[test]
fn a_sessions_commit_resolves_its_remote_keys_when_it_starts() {
    let rig = Rig::new();
    let rng = Arc::new(DeterministicKeyRng::from_seed(13));
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng.clone(),
        KeyRingConfig::default(),
    ));
    let custodian = Arc::new(RemoteCounting {
        inner: LocalCustodian::new(vec![(1, [8; 32])], rng),
        unwraps: AtomicU64::new(0),
    });
    ring.register(Arc::clone(&custodian) as Arc<dyn engram_crypto::Custodian>);
    ring.bind_realm(Realm(1), Arc::clone(&custodian) as Arc<dyn engram_crypto::Custodian>);
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let graph = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    let g = Arc::clone(&graph);
    let resolver: Arc<GraphResolver> = Arc::new(move |_: Realm, _: Namespace| Ok(Arc::clone(&g)));
    let mut s = BoltServer::routed(resolver, Arc::clone(&graph));
    s.set_security(Arc::clone(&rig.security));
    assert_eq!(hello(&mut s, &[]).0, 0x70);
    assert_eq!(logon(&mut s, "wendy", "pw").0, 0x70);
    // A first write: the realm's keys, and a sealer for its namespace.
    let r = run(&mut s, "CREATE (:Before {v: 0})");
    assert!(r.iter().all(|(tag, _)| *tag != 0x7F), "the first write: {r:?}");

    let begin = replies(&s.feed(&msg(0x11, vec![map(&[])])).expect("begin"));
    assert_eq!(begin[0].0, 0x70, "BEGIN: {begin:?}");
    let r = run(&mut s, "CREATE (:Inside {v: 1})");
    assert!(r.iter().all(|(tag, _)| *tag != 0x7F), "the transaction's statement: {r:?}");
    // The realm rotates before the COMMIT: the writes it publishes are sealed
    // under a generation nobody has unwrapped. The ring holds a key it makes
    // from its making (a pass running meanwhile is served it), so here it
    // gives the realm's keys up after the rotation, as a full cache would.
    let rotated = store.at_rest().expect("sealed").rotate(Realm(1)).expect("rotate");
    ring.evict(Realm(1));
    assert!(
        !ring.resident().contains(&KeyId::new(Realm(1), rotated)),
        "the fixture: a rotation leaves its new generation unwrapped"
    );
    let before = custodian.unwraps.load(Ordering::SeqCst);
    // Traced, to see where the new generation was asked for: a commit that
    // made its sealer with no keys resolved unwrapped it inline, under the
    // store's sealer latch, and succeeded all the same.
    let (commit, trace) = engram_observe::with_trace(|| replies(&s.feed(&msg(0x12, vec![])).expect("commit")));
    assert_eq!(commit[0].0, 0x70, "a COMMIT after a rotation of its remote realm was refused: {commit:?}");
    assert!(
        custodian.unwraps.load(Ordering::SeqCst) > before,
        "the new generation was unwrapped for the commit"
    );
    let counted = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
    assert_eq!(
        counted("store.statements whose keys were resolved at their start"),
        1,
        "the COMMIT resolved its keys at its start, once: {:?}",
        trace.counters()
    );
    assert!(
        counted("keyring.keys resolved at a statement's start") > 0,
        "the COMMIT's start resolved its realm's keys, the new generation among them: {:?}",
        trace.counters()
    );
    let r = run(&mut s, "MATCH (n:Inside) RETURN n.v AS v");
    assert_eq!(r[0].0, 0x70, "{r:?}");
    assert_eq!(
        r.iter().filter(|(tag, _)| *tag == 0x71).count(),
        1,
        "what the transaction wrote is read back: {r:?}"
    );
}

/// A resolver that hands a session the wrong graph — a routing fault, not a
/// permission — reads the session nothing of it (remediation plan NEW-1). The
/// statement's key view is the coordinate the session asked the resolver
/// for, whatever graph came back; and the refusal names nothing of where the
/// fault reached.
#[test]
fn a_session_handed_another_namespaces_graph_reads_nothing_of_it() {
    const REFUSED: &str = "the statement was refused: it reached data outside the namespaces it may read, \
                           and nothing of that data was returned";
    let rig = Rig::new();
    let mine = Arc::clone(&rig.graphs[&(1, 1)]);
    // Their rows: realm 1's other namespace, and realm 2's.
    let their_namespace = Arc::new(Graph::new(mine.shared_store(), Realm(1), Namespace(2)));
    let their_realm = Arc::clone(&rig.graphs[&(2, 1)]);
    let create = |g: &Graph, secret: &str| {
        let q = engram_cypher::parse_statement(&format!("CREATE (:Doc {{secret: '{secret}'}})")).expect("parse");
        engram_graph::run_query(g, &q, BTreeMap::new()).expect("create");
    };
    create(&their_namespace, "THEIR-SECRET");
    create(&their_realm, "THEIR-SECRET");
    create(&mine, "mine");
    // Every coordinate the session asks for answers `handed`.
    let session = |handed: Arc<Graph>| {
        let resolver: Arc<GraphResolver> = Arc::new(move |_: Realm, _: Namespace| Ok(Arc::clone(&handed)));
        let mut s = BoltServer::routed(resolver, Arc::clone(&mine));
        s.set_security(Arc::clone(&rig.security));
        s
    };
    let hello_mine: &[(&str, Value)] = &[("realm", Value::Int(1)), ("namespace", Value::Int(1))];
    // Each principal may read the graph it is handed; neither asked for it.
    for (who, handed, arm) in [
        ("alice", Arc::clone(&their_namespace), "another namespace of its realm"),
        ("multi", Arc::clone(&their_realm), "another realm, which the principal also reads"),
    ] {
        let mut s = session(handed);
        assert_eq!(hello(&mut s, hello_mine).0, 0x70);
        let (tag, m) = logon(&mut s, who, "pw");
        assert_eq!(tag, 0x70, "{who} logs on: {m:?}");
        let mut b = msg(0x10, vec![Pack::Value(s_("MATCH (n:Doc) RETURN n.secret AS s")), map(&[]), map(&[])]);
        b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
        let bytes = s.feed(&b).expect("run");
        let r = replies(&bytes);
        assert_eq!(r[0].0, 0x7F, "{arm}: a session handed the wrong graph was answered: {r:?}");
        assert_eq!(code(&r[0].1), "Neo.DatabaseError.Statement.ExecutionFailed", "{arm}");
        assert_eq!(r[0].1.get("message"), Some(&s_(REFUSED)), "{arm}: the refusal says only what it is");
        assert!(r.iter().all(|(tag, _)| *tag != 0x71), "{arm}: a row was streamed from the wrong graph: {r:?}");
        let said = String::from_utf8_lossy(&bytes);
        for leaked in ["THEIR-SECRET", "realm 2", "namespace 2"] {
            assert!(!said.contains(leaked), "{arm}: the reply names `{leaked}`: {said}");
        }
    }
    // The control: handed the graph it asked for, the same session reads it.
    let mut s = session(Arc::clone(&mine));
    assert_eq!(hello(&mut s, hello_mine).0, 0x70);
    assert_eq!(logon(&mut s, "alice", "pw").0, 0x70);
    let mut b = msg(0x10, vec![Pack::Value(s_("MATCH (n:Doc) RETURN n.secret AS s")), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    let bytes = s.feed(&b).expect("run");
    assert_eq!(rows(&bytes), vec![vec![s_("mine")]], "{:?}", replies(&bytes));
}

// ─── Transactions, extras and re-authentication ─────────────────────────────

/// A session logged on with a bearer token from [`Tokens`].
fn bearer(rig: &Rig, token: &str) -> BoltServer {
    let mut s = rig.session();
    assert_eq!(hello(&mut s, &[]).0, 0x70);
    let r = replies(
        &s.feed(&msg(0x6A, vec![map(&[("scheme", s_("bearer")), ("credentials", s_(token))])]))
            .expect("logon"),
    );
    assert_eq!(r[0].0, 0x70, "{token} logs on: {:?}", r[0].1);
    s
}

fn send(s: &mut BoltServer, tag: u8, fields: Vec<Pack>) -> Vec<(u8, BTreeMap<String, Value>)> {
    replies(&s.feed(&msg(tag, fields)).expect("feed"))
}

/// RUN `q` with `extras`, then PULL everything.
fn run_with(s: &mut BoltServer, q: &str, extras: &[(&str, Value)]) -> Vec<(u8, BTreeMap<String, Value>)> {
    let mut b = msg(0x10, vec![Pack::Value(s_(q)), map(&[]), map(extras)]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    replies(&s.feed(&b).expect("run"))
}

/// Every RECORD's row in `bytes`.
fn rows(bytes: &[u8]) -> Vec<Vec<Value>> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
        at += 2;
        if size == 0 {
            if let Ok(Pack::Struct { tag: 0x71, fields }) = Decoder::new(&payload).decode() {
                if let Some(Ok(Value::List(row))) = fields.into_iter().next().map(|f| f.into_value()) {
                    out.push(row.to_vec());
                }
            }
            payload.clear();
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

/// How many `label` nodes another session — a reader of realm 1 — sees.
fn count(rig: &Rig, label: &str) -> i64 {
    let mut s = ready(rig, "alice", &[]);
    let mut b = msg(
        0x10,
        vec![Pack::Value(s_(&format!("MATCH (x:{label}) RETURN count(x) AS c"))), map(&[]), map(&[])],
    );
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    match rows(&s.feed(&b).expect("count")).first().and_then(|r| r.first()) {
        Some(Value::Int(n)) => *n,
        other => panic!("no count: {other:?}"),
    }
}

fn message(m: &BTreeMap<String, Value>) -> String {
    match m.get("message") {
        Some(Value::Str(s)) => s.clone(),
        other => panic!("no failure message: {other:?}"),
    }
}

/// COMMIT is a statement boundary (remediation plan M1), as RUN and BEGIN
/// are: a principal whose token expired, or whose sessions were revoked,
/// while its transaction was open publishes nothing it buffered. The
/// transaction is rolled back, the refusal is on the record, and another
/// session counts nothing.
#[test]
fn a_commit_after_expiry_or_revocation_publishes_nothing() {
    let rig = Rig::new();
    let exp = rig.clock.load(Ordering::Relaxed) + 60_000;
    let mut expiring = bearer(&rig, &format!("bob:{exp}:writer"));
    assert_eq!(send(&mut expiring, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
    assert_eq!(run(&mut expiring, "CREATE (:AfterExpiry)").last().map(|r| r.0), Some(0x70));
    rig.advance(60_000);
    let expired = send(&mut expiring, 0x12, vec![]);
    assert_eq!(
        count(&rig, "AfterExpiry"),
        0,
        "an expired principal's buffered write was published at COMMIT: {expired:?}"
    );
    assert_eq!(expired[0].0, 0x7F);
    assert_eq!(code(&expired[0].1), "Neo.ClientError.Security.TokenExpired");

    let mut w = ready(&rig, "wendy", &[]);
    assert_eq!(send(&mut w, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
    assert_eq!(run(&mut w, "CREATE (:AfterRevocation)").last().map(|r| r.0), Some(0x70));
    rig.advance(10);
    {
        let mut guard = rig.policy.write().expect("lock");
        let mut next = (**guard).clone();
        next.revoke_sessions("local", "wendy", rig.clock.load(Ordering::Relaxed));
        *guard = Arc::new(next);
    }
    let revoked = send(&mut w, 0x12, vec![]);
    assert_eq!(
        count(&rig, "AfterRevocation"),
        0,
        "a revoked principal's buffered write was published at COMMIT: {revoked:?}"
    );
    assert_eq!(revoked[0].0, 0x7F);
    assert_eq!(code(&revoked[0].1), "Neo.ClientError.Security.Unauthorized");

    let events = rig.audit.0.lock().expect("lock");
    for (who, why) in [("bob", "token expired"), ("wendy", "sessions revoked")] {
        assert!(
            events.iter().any(|(_, actor, e)| actor.as_deref() == Some(who)
                && matches!(e, AuditEvent::AuthFailed { scheme, reason, .. } if scheme == "session" && reason == why)),
            "{who}'s refused COMMIT is not on the record"
        );
    }
}

/// A COMMIT inside the token's lifetime publishes — a catalogue change
/// between the write and the COMMIT recompiles the session's policy on the
/// way, and takes nothing from it.
#[test]
fn a_commit_within_the_token_lifetime_publishes() {
    let rig = Rig::new();
    let exp = rig.clock.load(Ordering::Relaxed) + 60_000;
    let mut s = bearer(&rig, &format!("carl:{exp}:writer"));
    assert_eq!(send(&mut s, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
    assert_eq!(run(&mut s, "CREATE (:WithinLifetime)").last().map(|r| r.0), Some(0x70));
    rig.advance(59_000);
    {
        let mut guard = rig.policy.write().expect("lock");
        let mut next = (**guard).clone();
        next.declare_role("unrelated", None).expect("role");
        *guard = Arc::new(next);
    }
    let r = send(&mut s, 0x12, vec![]);
    assert_eq!(r[0].0, 0x70, "{:?}", r[0].1);
    assert!(
        matches!(r[0].1.get("bookmark"), Some(Value::Str(b)) if b.starts_with("eg3:")),
        "a COMMIT answers with a bookmark: {:?}",
        r[0].1
    );
    assert_eq!(count(&rig, "WithinLifetime"), 1);
}

/// Bolt's `imp_user`, `db` and `mode` extras are refused or honoured, never
/// ignored (remediation plan M4). Impersonation is refused by name, on
/// BEGIN, RUN and ROUTE alike, and on the record; a `db` naming anything but
/// the session's graph is refused; `mode: "r"` makes the transaction or the
/// statement read-only, so a write in it is refused and nothing is written.
#[test]
fn an_impersonation_request_is_refused_not_ignored() {
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);

    let r = send(&mut w, 0x11, vec![map(&[("imp_user", s_("alice"))])]);
    assert_eq!(r[0].0, 0x7F, "a BEGIN as another user was accepted: {:?}", r[0].1);
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden");
    assert!(message(&r[0].1).contains("impersonation is not supported"), "{:?}", r[0].1);
    reset(&mut w);
    let r = run_with(&mut w, "CREATE (:Impersonated)", &[("imp_user", s_("alice"))]);
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden", "a RUN as another user");
    reset(&mut w);
    let r = send(
        &mut w,
        0x66,
        vec![map(&[]), Pack::Value(Value::List(Arc::new(vec![]))), map(&[("imp_user", s_("alice"))])],
    );
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden", "a ROUTE as another user");
    reset(&mut w);
    assert_eq!(count(&rig, "Impersonated"), 0);

    // A database other than the session's graph.
    let r = send(&mut w, 0x11, vec![map(&[("db", s_("other"))])]);
    assert_eq!(r[0].0, 0x7F, "a BEGIN on another database was accepted: {:?}", r[0].1);
    assert_eq!(code(&r[0].1), "Neo.ClientError.Database.DatabaseNotFound");
    reset(&mut w);
    let r = run_with(&mut w, "CREATE (:ElsewhereDb)", &[("db", s_("elsewhere"))]);
    assert_eq!(code(&r[0].1), "Neo.ClientError.Database.DatabaseNotFound");
    reset(&mut w);
    // `system` is there, and has no graph to write to.
    let r = run_with(&mut w, "CREATE (:ElsewhereDb)", &[("db", s_("system"))]);
    assert_eq!(code(&r[0].1), "Neo.ClientError.Statement.SemanticError");
    reset(&mut w);
    assert_eq!(count(&rig, "ElsewhereDb"), 0);

    // A read transaction, and a read statement, write nothing.
    assert_eq!(send(&mut w, 0x11, vec![map(&[("mode", s_("r"))])])[0].0, 0x70, "a read BEGIN");
    let r = run(&mut w, "CREATE (:InReadMode)");
    assert_eq!(r[0].0, 0x7F, "a write in a read transaction was accepted: {r:?}");
    assert_eq!(code(&r[0].1), "Neo.ClientError.Statement.AccessMode");
    reset(&mut w);
    for q in ["CREATE (:InReadMode)", "MATCH (n) DETACH DELETE n", "CREATE INDEX im FOR (n:InReadMode) ON (n.p)"] {
        let r = run_with(&mut w, q, &[("mode", s_("r"))]);
        assert_eq!(r[0].0, 0x7F, "{q}: a write in read mode was accepted: {r:?}");
        assert_eq!(code(&r[0].1), "Neo.ClientError.Statement.AccessMode", "{q}");
        reset(&mut w);
    }
    assert_eq!(count(&rig, "InReadMode"), 0);
    // A mode that is neither is refused, not taken for a write.
    let r = send(&mut w, 0x11, vec![map(&[("mode", s_("x"))])]);
    assert_eq!(code(&r[0].1), "Neo.ClientError.Request.Invalid");
    reset(&mut w);

    // The session's own graph by name, in write mode, is what it always was.
    assert_eq!(send(&mut w, 0x11, vec![map(&[("db", s_("neo4j")), ("mode", s_("w"))])])[0].0, 0x70);
    assert_eq!(run(&mut w, "CREATE (:Named)").last().map(|r| r.0), Some(0x70));
    assert_eq!(send(&mut w, 0x12, vec![])[0].0, 0x70, "COMMIT");
    assert_eq!(count(&rig, "Named"), 1);

    let impersonations = rig
        .audit
        .0
        .lock()
        .expect("lock")
        .iter()
        .filter(|(_, who, e)| {
            who.as_deref() == Some("wendy") && matches!(e, AuditEvent::Denied { action, .. } if action == "IMPERSONATE")
        })
        .count();
    assert_eq!(impersonations, 3, "every impersonation request is on the record");
}

/// A driver's read transaction on a read-only role still reads: `mode: "r"`
/// holds a statement to reading, and a reader's statements already read.
#[test]
fn a_read_transaction_on_a_read_only_role_still_reads() {
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    assert_eq!(run(&mut w, "CREATE (:Readable)").last().map(|r| r.0), Some(0x70));
    let mut a = ready(&rig, "alice", &[]);
    assert_eq!(send(&mut a, 0x11, vec![map(&[("mode", s_("r")), ("db", s_("neo4j"))])])[0].0, 0x70, "BEGIN");
    let mut b = msg(0x10, vec![Pack::Value(s_("MATCH (x:Readable) RETURN count(x) AS c")), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    assert_eq!(rows(&a.feed(&b).expect("run")), vec![vec![Value::Int(1)]]);
    assert_eq!(send(&mut a, 0x12, vec![])[0].0, 0x70, "COMMIT");
    for q in ["MATCH (x:Readable) RETURN count(x) AS c", "CALL db.labels() YIELD label RETURN label"] {
        assert_eq!(run_with(&mut a, q, &[("mode", s_("r"))]).last().map(|r| r.0), Some(0x70), "{q}");
    }
}

/// LOGOFF returns the session to the placeholder a new connection starts on
/// (remediation plan L4), never the graph the principal before it bound: a
/// LOGON that binds nothing — an administrator's — then holds the same
/// placeholder a fresh one does, runs no statement on the previous graph,
/// and is handed no bookmark of it.
#[test]
fn logoff_then_an_admin_only_logon_holds_no_graph() {
    let rig = Rig::new();
    let mut s = ready(&rig, "tess", &[]);
    assert_eq!(s.graph().coordinate(), (Realm(2), Namespace(1)), "tess binds her one realm");
    assert_eq!(run(&mut s, "MATCH (n) RETURN count(n)").last().map(|r| r.0), Some(0x70));
    assert_eq!(send(&mut s, 0x6B, vec![])[0].0, 0x70, "LOGOFF");
    let (tag, m) = logon(&mut s, "kira", "pw");
    assert_eq!(tag, 0x70, "an administrator logs on: {m:?}");
    let fresh = ready(&rig, "kira", &[]);
    assert_eq!(
        s.graph().coordinate(),
        fresh.graph().coordinate(),
        "after LOGOFF the session kept the previous principal's graph"
    );
    assert_ne!(s.graph().coordinate(), (Realm(2), Namespace(1)));
    assert_eq!(code(&run(&mut s, "MATCH (n) RETURN count(n)")[0].1), "Neo.ClientError.Security.Forbidden");
    reset(&mut s);
    assert_eq!(send(&mut s, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
    let r = send(&mut s, 0x12, vec![]);
    assert_eq!(r[0].0, 0x70, "COMMIT: {r:?}");
    // A session bound to no graph is handed no bookmark at all — not the
    // previous principal's graph's, nor the placeholder's — and no empty one
    // either: a driver keeps the bookmarks it holds when the key is absent.
    assert!(
        !r[0].1.contains_key("bookmark"),
        "the administrator's COMMIT was handed a bookmark: {:?}",
        r[0].1
    );
}

/// Answers every administrative statement with no rows: enough to show one
/// reached its executor.
struct Answers;

impl AdminExecutor for Answers {
    fn execute(&self, _: &mut AdminContext<'_>, _: &AdminCmd) -> Result<QueryResult, AdminRefusal> {
        Ok(QueryResult {
            columns: vec!["name".into()],
            rows: Vec::new(),
        })
    }
}

/// A session bound to no graph runs nothing that needs one, whatever its
/// policy grants on the placeholder it holds (remediation plan L4). A reader
/// of two realms that administers one of them logs on naming no coordinate:
/// which realm it meant is ambiguous, so it binds no graph and administers.
/// Its session holds the placeholder, realm 1's default graph, which its
/// reader grant covers — and it still reads nothing there, on the record.
/// Its administrative statements run as before.
#[test]
fn a_session_bound_to_no_graph_reads_nothing_its_policy_allows_on_the_placeholder() {
    let rig = Rig::new();
    let mut sec = SessionSecurity::clone(&rig.security);
    sec.admin = Some(Arc::new(Answers));
    sec.admin_step_up = false;
    let mut s = rig.session();
    s.set_security(Arc::new(sec));
    // Over TLS: administration needs it, from loopback too (decision D11).
    s.set_transport(true, true);
    assert_eq!(hello(&mut s, &[]).0, 0x70);
    let (tag, m) = logon(&mut s, "tina", "pw");
    assert_eq!(tag, 0x70, "tina logs on: {m:?}");
    assert_eq!(s.graph().coordinate(), (Realm(1), Namespace(1)), "the placeholder is realm 1's default graph");
    // The control: her policy reads the placeholder, so what refuses her
    // below is that her session is bound to none, not a grant she lacks.
    let policy = SessionPolicy::compile(
        s.principal().expect("logged on"),
        &rig.policy.read().expect("lock"),
        rig.clock.load(Ordering::Relaxed),
    )
    .expect("compile");
    assert!(policy.may(Action::Read, &Resource::Namespace(Realm(1), Namespace(1))));
    for q in ["MATCH (n) RETURN count(n)", "RETURN 1", "CALL db.labels() YIELD label RETURN label"] {
        let r = run(&mut s, q);
        assert_eq!(r[0].0, 0x7F, "{q}: a session bound to no graph ran on the placeholder: {r:?}");
        assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden", "{q}");
        assert!(message(&r[0].1).contains("bound to no graph"), "{q}: {:?}", r[0].1);
        reset(&mut s);
    }
    assert_eq!(run(&mut s, "SHOW ROLES").last().map(|r| r.0), Some(0x70), "its administration runs");
    let denials = rig
        .audit
        .0
        .lock()
        .expect("lock")
        .iter()
        .filter(|(_, who, e)| who.as_deref() == Some("tina") && matches!(e, AuditEvent::Denied { action, .. } if action == "READ"))
        .count();
    assert_eq!(denials, 3, "every refusal is on the record");
}

/// What a session may read and write below its graph is its policy's, which
/// stands between compilations: it is resolved once for the graph and the
/// policy, not again for every statement (remediation plan V12). A catalogue
/// change compiles the policy again at the next statement, and the scopes are
/// resolved afresh from it, so what was revoked is not read from a scope
/// resolved before.
#[test]
fn a_sessions_scopes_are_resolved_once_per_policy_not_per_statement() {
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    let resolved = |w: &mut BoltServer| {
        let ((), trace) = engram_observe::with_trace(|| {
            for _ in 0..10 {
                assert_eq!(run(w, "MATCH (n) RETURN count(n)").last().map(|r| r.0), Some(0x70));
            }
        });
        trace.counters().get("bolt.statement scopes resolved from the policy").copied().unwrap_or(0)
    };
    assert_eq!(resolved(&mut w), 1, "ten statements resolved their session's scopes once each");
    assert_eq!(resolved(&mut w), 0, "ten more statements under the same policy resolved them again");
    change_policy(&rig, |p| deny_writing_label(p, "Archived"));
    assert_eq!(resolved(&mut w), 1, "a policy compiled again kept the scopes resolved under the last");
    let r = run(&mut w, "CREATE (:Archived)");
    assert_eq!(r[0].0, 0x7F, "a write the recompiled policy denies was admitted under a scope resolved before: {r:?}");
}

/// Make `change` to `rig`'s security catalogue, as an administrative
/// statement would: every open session meets it at its next statement.
fn change_policy(rig: &Rig, change: impl FnOnce(&mut PolicySnapshot)) {
    let mut guard = rig.policy.write().expect("lock");
    let mut next = (**guard).clone();
    change(&mut next);
    *guard = Arc::new(next);
}

/// Whether `who` has a denial of `action` on the record.
fn denied(rig: &Rig, who: &str, action: &str) -> bool {
    rig.audit
        .0
        .lock()
        .expect("lock")
        .iter()
        .any(|(_, actor, e)| actor.as_deref() == Some(who) && matches!(e, AuditEvent::Denied { action: a, .. } if a == action))
}

/// A transaction's writes are published at its `COMMIT`, so that is where
/// the rights they were made under are decided again (remediation plan M1).
/// A WRITE grant revoked, a time-boxed one that expired, or a DENY DELETE
/// made after a statement buffered its write, refuses the `COMMIT` by name
/// and on the record, and another session sees nothing of it.
#[test]
fn a_commit_after_its_write_grant_was_revoked_publishes_nothing() {
    // The writer's WRITE grant is revoked between the CREATE and the COMMIT.
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    assert_eq!(send(&mut w, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
    assert_eq!(run(&mut w, "CREATE (:AfterGrantRevoked)").last().map(|r| r.0), Some(0x70));
    change_policy(&rig, |p| {
        p.revoke(&Grant::new("writer", Effect::Allow, Action::Write, Resource::Realm(Realm(1))).expect("g"));
    });
    let r = send(&mut w, 0x12, vec![]);
    assert_eq!(
        count(&rig, "AfterGrantRevoked"),
        0,
        "a write whose grant was revoked before COMMIT was published: {r:?}"
    );
    assert_eq!(r[0].0, 0x7F);
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden");
    assert!(message(&r[0].1).contains("may no longer write to this graph"), "{:?}", r[0].1);
    assert!(denied(&rig, "wendy", "WRITE"), "the refused COMMIT is not on the record");
    reset(&mut w);
    // The transaction is gone: the next BEGIN starts clean.
    assert_eq!(send(&mut w, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN after the refused COMMIT");

    // A time-boxed WRITE grant passes its expiry between the two: the policy
    // recompiles at COMMIT without the catalogue moving, and loses it.
    let rig = Rig::new();
    let until = rig.clock.load(Ordering::Relaxed) + 1_000;
    change_policy(&rig, |p| {
        p.declare_role("temp", None).expect("role");
        p.grant(Grant::new("temp", Effect::Allow, Action::Read, Resource::Realm(Realm(1))).expect("g"))
            .expect("grant");
        p.grant(Grant::new("temp", Effect::Allow, Action::Write, Resource::Realm(Realm(1))).expect("g").valid_until(until))
            .expect("grant");
    });
    let exp = rig.clock.load(Ordering::Relaxed) + 60_000;
    let mut t = bearer(&rig, &format!("tim:{exp}:temp"));
    assert_eq!(send(&mut t, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
    let r = run(&mut t, "CREATE (:AfterGrantExpired)");
    assert_eq!(r.last().map(|r| r.0), Some(0x70), "{r:?}");
    rig.advance(1_000);
    let r = send(&mut t, 0x12, vec![]);
    assert_eq!(
        count(&rig, "AfterGrantExpired"),
        0,
        "a write whose grant expired before COMMIT was published: {r:?}"
    );
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden");
    assert!(denied(&rig, "tim", "WRITE"), "the refused COMMIT is not on the record");

    // A delete, and a DENY DELETE made before its COMMIT.
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    assert_eq!(run(&mut w, "CREATE (:Survivor)").last().map(|r| r.0), Some(0x70));
    assert_eq!(send(&mut w, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
    assert_eq!(run(&mut w, "MATCH (n:Survivor) DETACH DELETE n").last().map(|r| r.0), Some(0x70));
    change_policy(&rig, |p| {
        p.grant(Grant::new("writer", Effect::Deny, Action::Delete, Resource::Realm(Realm(1))).expect("g"))
            .expect("grant");
    });
    let r = send(&mut w, 0x12, vec![]);
    assert_eq!(count(&rig, "Survivor"), 1, "a delete denied before COMMIT was published: {r:?}");
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden");
    assert!(message(&r[0].1).contains("may no longer delete from this graph"), "{:?}", r[0].1);
    assert!(denied(&rig, "wendy", "DELETE"), "the refused COMMIT is not on the record");
}

/// A grant that narrows what a transaction may write — a DENY WRITE on the
/// label it wrote, made after the write and before the `COMMIT` — publishes
/// nothing either (remediation plan M1). The session still writes, so the
/// refusal is transient: a driver retries the transaction, and the retry is
/// authorized afresh, refused where it writes the denied label and
/// committed where it does not.
#[test]
fn a_commit_after_its_write_scope_narrowed_publishes_nothing() {
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    assert_eq!(send(&mut w, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
    assert_eq!(run(&mut w, "CREATE (:Narrowed)").last().map(|r| r.0), Some(0x70));
    change_policy(&rig, |p| {
        let denied = Resource::Label {
            realm: Realm(1),
            ns: Namespace(1),
            label: "Narrowed".into(),
        };
        p.grant(Grant::new("writer", Effect::Deny, Action::Write, denied).expect("g")).expect("grant");
    });
    let r = send(&mut w, 0x12, vec![]);
    assert_eq!(count(&rig, "Narrowed"), 0, "a write to a label denied before COMMIT was published: {r:?}");
    assert_eq!(r[0].0, 0x7F);
    assert_eq!(code(&r[0].1), "Neo.TransientError.Transaction.Outdated");
    assert!(denied(&rig, "wendy", "WRITE"), "the refused COMMIT is not on the record");
    reset(&mut w);
    // Retried, the same write is refused where it runs, by name.
    assert_eq!(send(&mut w, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
    let r = run(&mut w, "CREATE (:Narrowed)");
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden", "{r:?}");
    reset(&mut w);
    // And a transaction under the narrowed grants commits what they allow.
    assert_eq!(send(&mut w, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
    assert_eq!(run(&mut w, "CREATE (:StillWritable)").last().map(|r| r.0), Some(0x70));
    assert_eq!(send(&mut w, 0x12, vec![])[0].0, 0x70, "COMMIT");
    assert_eq!(count(&rig, "StillWritable"), 1);
}

/// A DENY WRITE on `label`, in realm 1's graph, for the writer role.
fn deny_writing_label(p: &mut PolicySnapshot, label: &str) {
    let on = Resource::Label {
        realm: Realm(1),
        ns: Namespace(1),
        label: label.into(),
    };
    p.grant(Grant::new("writer", Effect::Deny, Action::Write, on).expect("g")).expect("grant");
}

/// What `COMMIT` decides again is what the transaction's writes touched, not
/// the whole of what the session may write: a DENY WRITE on a label the
/// transaction never wrote, made between its write and its `COMMIT`, leaves
/// the `COMMIT` alone, and it publishes.
#[test]
fn an_unrelated_deny_write_does_not_refuse_a_commit() {
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    assert_eq!(send(&mut w, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
    assert_eq!(run(&mut w, "CREATE (:WrittenLabel)").last().map(|r| r.0), Some(0x70));
    change_policy(&rig, |p| deny_writing_label(p, "NeverWritten"));
    let r = send(&mut w, 0x12, vec![]);
    assert_eq!(r[0].0, 0x70, "a DENY WRITE on a label the transaction never wrote refused its COMMIT: {:?}", r[0].1);
    assert_eq!(count(&rig, "WrittenLabel"), 1);
    assert!(!denied(&rig, "wendy", "WRITE"), "nothing was refused, so nothing is on the record as refused");
}

/// What `COMMIT` decides again is what it publishes (L-1163): the
/// transaction's buffered writes against its snapshot, read at the `COMMIT`,
/// not a note of each write kept as it was made. A label the transaction
/// added and removed again, and a property it set back to the value it had,
/// are not published, so a DENY WRITE on them made before the `COMMIT`
/// refuses nothing; a DENY WRITE on the label it did leave on the node
/// refuses the `COMMIT`, by name.
#[test]
fn a_label_a_transaction_added_and_removed_again_is_not_decided_again_at_its_commit() {
    let transaction = |w: &mut BoltServer| {
        assert_eq!(run(w, "CREATE (:Base {k: 1})").last().map(|r| r.0), Some(0x70));
        assert_eq!(send(w, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
        assert_eq!(run(w, "MATCH (b:Base) SET b:Interim, b.k = 5").last().map(|r| r.0), Some(0x70));
        assert_eq!(run(w, "MATCH (b:Base) REMOVE b:Interim SET b.k = 1, b:Final").last().map(|r| r.0), Some(0x70));
    };
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    transaction(&mut w);
    change_policy(&rig, |p| {
        deny_writing_label(p, "Interim");
        let on = Resource::Property { realm: Realm(1), ns: Namespace(1), property: "k".into() };
        p.grant(Grant::new("writer", Effect::Deny, Action::Write, on).expect("g")).expect("grant");
    });
    let r = send(&mut w, 0x12, vec![]);
    assert_eq!(r[0].0, 0x70, "a deny on what the transaction undid refused its COMMIT: {:?}", r[0].1);
    assert_eq!(count(&rig, "Final"), 1, "it published");
    assert!(!denied(&rig, "wendy", "WRITE"), "nothing was refused, so nothing is on the record as refused");

    // The control: a deny on the label the transaction left on the node.
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    transaction(&mut w);
    change_policy(&rig, |p| deny_writing_label(p, "Final"));
    let r = send(&mut w, 0x12, vec![]);
    assert_eq!(r[0].0, 0x7F, "a deny on the label the transaction added did not refuse its COMMIT");
    assert_eq!(code(&r[0].1), "Neo.TransientError.Transaction.Outdated");
    assert!(message(&r[0].1).contains("`Final`"), "the refusal names the label: {:?}", r[0].1);
    assert_eq!(count(&rig, "Final"), 0, "nothing of the transaction was published");
}

/// Every kind of write a transaction makes — a property set, a label added,
/// a relationship and a node created, a node deleted — is re-checked at
/// `COMMIT` by the labels, relationship types and properties it touched. A
/// deny on a label, a type and a property the transaction never wrote
/// refuses none of it; a deny on a property it did write refuses the
/// `COMMIT`, naming that property as the write choke point does.
#[test]
fn a_deny_on_a_label_the_transaction_never_wrote_does_not_refuse_its_commit() {
    // The writes, from one transaction, over two committed nodes.
    let transaction = |w: &mut BoltServer| {
        assert_eq!(run(w, "CREATE (:Base {k: 1}), (:Gone)").last().map(|r| r.0), Some(0x70));
        assert_eq!(send(w, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
        let r = run(w, "MATCH (b:Base) SET b.k = 2, b:Tagged CREATE (b)-[:TOWS {w: 1}]->(:Fresh {p: 1})");
        assert_eq!(r.last().map(|r| r.0), Some(0x70), "{r:?}");
        assert_eq!(run(w, "MATCH (g:Gone) DELETE g").last().map(|r| r.0), Some(0x70));
    };
    let (realm, ns) = (Realm(1), Namespace(1));

    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    transaction(&mut w);
    change_policy(&rig, |p| {
        deny_writing_label(p, "Untouched");
        let deny = |on| Grant::new("writer", Effect::Deny, Action::Write, on).expect("g");
        p.grant(deny(Resource::RelType { realm, ns, rel_type: "IGNORED".into() })).expect("grant");
        p.grant(deny(Resource::Property { realm, ns, property: "never".into() })).expect("grant");
    });
    let r = send(&mut w, 0x12, vec![]);
    assert_eq!(r[0].0, 0x70, "a deny on what the transaction never wrote refused its COMMIT: {:?}", r[0].1);
    assert_eq!((count(&rig, "Fresh"), count(&rig, "Tagged"), count(&rig, "Gone")), (1, 1, 0), "it published");

    // The control: the same transaction, and a deny on a property it wrote.
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    transaction(&mut w);
    change_policy(&rig, |p| {
        let on = Resource::Property { realm, ns, property: "p".into() };
        p.grant(Grant::new("writer", Effect::Deny, Action::Write, on).expect("g")).expect("grant");
    });
    let r = send(&mut w, 0x12, vec![]);
    assert_eq!(r[0].0, 0x7F, "a deny on a property the transaction wrote did not refuse its COMMIT");
    assert!(message(&r[0].1).contains("may not WRITE the property `p`"), "{:?}", r[0].1);
    assert_eq!((count(&rig, "Fresh"), count(&rig, "Gone")), (0, 1), "nothing of the transaction was published");
    assert!(denied(&rig, "wendy", "WRITE"), "the refused COMMIT is on the record");
}

/// A WRITE grant below the graph — on one label — revoked after the
/// transaction wrote that label and before its `COMMIT` publishes nothing,
/// though the session still writes another label: the write it made is the
/// one decided again, and it is refused by name.
#[test]
fn a_write_whose_grant_is_revoked_before_commit_is_not_published() {
    let rig = Rig::new();
    let (realm, ns) = (Realm(1), Namespace(1));
    let label = |l: &str| Resource::Label { realm, ns, label: l.into() };
    change_policy(&rig, |p| {
        p.declare_role("labeller", None).expect("role");
        p.grant(Grant::new("labeller", Effect::Allow, Action::Read, Resource::Realm(realm)).expect("g")).expect("grant");
        for l in ["Granted", "AlsoGranted"] {
            p.grant(Grant::new("labeller", Effect::Allow, Action::Write, label(l)).expect("g")).expect("grant");
        }
    });
    let exp = rig.clock.load(Ordering::Relaxed) + 60_000;
    let mut s = bearer(&rig, &format!("lee:{exp}:labeller"));
    assert_eq!(send(&mut s, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
    assert_eq!(run(&mut s, "CREATE (:Granted)").last().map(|r| r.0), Some(0x70));
    change_policy(&rig, |p| {
        p.revoke(&Grant::new("labeller", Effect::Allow, Action::Write, label("Granted")).expect("g"));
    });
    let r = send(&mut s, 0x12, vec![]);
    assert_eq!(count(&rig, "Granted"), 0, "a write whose grant was revoked before COMMIT was published: {r:?}");
    assert_eq!(r[0].0, 0x7F);
    assert_eq!(code(&r[0].1), "Neo.TransientError.Transaction.Outdated");
    assert!(message(&r[0].1).contains("`Granted`"), "the refusal names the label: {:?}", r[0].1);
    assert!(denied(&rig, "lee", "WRITE"), "the refused COMMIT is not on the record");
}

/// The `COMMIT` re-check runs only when the session's policy moved since its
/// transaction's writes were checked: a `COMMIT` whose grants did not change
/// decides nothing again, and one after a grant made between the write and
/// the `COMMIT` decides once — and, the grant taking nothing away, publishes.
#[test]
fn a_commit_whose_grants_did_not_change_pays_no_recheck() {
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    let rechecks = |t: &engram_observe::Trace| {
        t.counters().get("bolt.commits rechecked after a policy change").copied().unwrap_or(0)
    };
    let (r, t) = engram_observe::with_trace(|| {
        assert_eq!(send(&mut w, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
        assert_eq!(run(&mut w, "CREATE (:Unchanged)").last().map(|r| r.0), Some(0x70));
        send(&mut w, 0x12, vec![])
    });
    assert_eq!(r[0].0, 0x70, "{:?}", r[0].1);
    assert_eq!(rechecks(&t), 0, "a COMMIT whose grants did not change was re-checked");

    let (r, t) = engram_observe::with_trace(|| {
        assert_eq!(send(&mut w, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
        assert_eq!(run(&mut w, "CREATE (:Regranted)").last().map(|r| r.0), Some(0x70));
        change_policy(&rig, |p| {
            p.grant(Grant::new("writer", Effect::Allow, Action::Read, Resource::Realm(Realm(2))).expect("g"))
                .expect("grant");
        });
        send(&mut w, 0x12, vec![])
    });
    assert_eq!(r[0].0, 0x70, "{:?}", r[0].1);
    assert_eq!(rechecks(&t), 1, "a COMMIT after a GRANT is re-checked once");
    assert_eq!((count(&rig, "Unchanged"), count(&rig, "Regranted")), (1, 1));
}

/// `ROUTE` is a statement boundary, as `RUN`, `BEGIN` and `COMMIT` are: a
/// principal whose sessions were revoked, or whose token expired, is refused
/// its next `ROUTE`, and the refusal is on the record.
#[test]
fn a_route_after_revocation_is_refused() {
    let route = |s: &mut BoltServer| send(s, 0x66, vec![map(&[]), Pack::Value(Value::List(Arc::new(vec![]))), map(&[])]);
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    assert_eq!(route(&mut w)[0].0, 0x70, "ROUTE");
    rig.advance(10);
    change_policy(&rig, |p| p.revoke_sessions("local", "wendy", rig.clock.load(Ordering::Relaxed)));
    let r = route(&mut w);
    assert_eq!(r[0].0, 0x7F, "a revoked principal's ROUTE was answered: {:?}", r[0].1);
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Unauthorized");

    let exp = rig.clock.load(Ordering::Relaxed) + 60_000;
    let mut b = bearer(&rig, &format!("bob:{exp}:writer"));
    assert_eq!(route(&mut b)[0].0, 0x70, "ROUTE");
    rig.advance(60_000);
    let r = route(&mut b);
    assert_eq!(r[0].0, 0x7F, "an expired principal's ROUTE was answered: {:?}", r[0].1);
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.TokenExpired");

    let events = rig.audit.0.lock().expect("lock");
    for (who, why) in [("wendy", "sessions revoked"), ("bob", "token expired")] {
        assert!(
            events.iter().any(|(_, actor, e)| actor.as_deref() == Some(who)
                && matches!(e, AuditEvent::AuthFailed { scheme, reason, .. } if scheme == "session" && reason == why)),
            "{who}'s refused ROUTE is not on the record"
        );
    }
}

/// `ROUTE`, a statement boundary, waits on what a statement waits on there:
/// an audit trail that takes no records refuses it, and so does a realm
/// whose keys its custodian cannot produce — each as transient, as it
/// refuses a `RUN`, so a driver retries rather than taking the server for
/// broken. Once the trail takes records again, `ROUTE` is answered.
#[test]
fn a_route_waits_on_the_audit_trail_and_its_realms_keys() {
    let route = |s: &mut BoltServer| send(s, 0x66, vec![map(&[]), Pack::Value(Value::List(Arc::new(vec![]))), map(&[])]);
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    assert_eq!(route(&mut w)[0].0, 0x70, "the control: ROUTE is answered");
    rig.audit.1.store(true, Ordering::Relaxed);
    let r = route(&mut w);
    assert_eq!((r[0].0, code(&r[0].1)), (0x7F, AUDIT_UNAVAILABLE.to_string()), "{:?}", r[0].1);
    reset(&mut w);
    rig.audit.1.store(false, Ordering::Relaxed);
    assert_eq!(route(&mut w)[0].0, 0x70, "ROUTE was refused once the trail took records again");

    let mut outage = SessionSecurity::clone(&rig.security);
    outage.prepare = Some(Arc::new(|_: Realm| {
        Err(KeysUnavailable {
            reference: [0x34; 6],
            first: true,
        })
    }));
    let mut s = rig.session();
    s.set_security(Arc::new(outage));
    assert_eq!(hello(&mut s, &[]).0, 0x70);
    assert_eq!(logon(&mut s, "wendy", "pw").0, 0x70);
    let r = route(&mut s);
    assert_eq!(r[0].0, 0x7F, "ROUTE was answered while its realm's keys could not be produced");
    assert_eq!(code(&r[0].1), "Neo.TransientError.General.DatabaseUnavailable", "{:?}", r[0].1);
    assert!(message(&r[0].1).contains("reference 343434343434"), "{:?}", r[0].1);
}

/// A session bound to no graph — a server administrator's, which reads no
/// tenant's data — holds the placeholder, the default tenant's graph, and is
/// handed no point of it: what it is told is the same, byte for byte,
/// whether or not the default tenant commits between its statements. A
/// bookmark there would be a point that moves with that tenant's commits,
/// and so would a snapshot pinned or listed there: the snapshot procedures
/// act on the session's own graph, so they are refused it by name, as every
/// statement that needs a graph is, and on the record.
#[test]
fn an_unbound_session_learns_nothing_of_the_default_tenants_commits() {
    let snapshots = ["CALL engram.snapshot.pin('p', 60)", "CALL engram.snapshot.list()", "CALL engram.snapshot.release('p')"];
    // Everything the administrator is told across a server procedure, the
    // snapshot procedures, a transaction, and the same again — with the
    // default tenant committing in the middle, or not — and whether its
    // refusals are on the record.
    let told = |tenant_commits: bool| {
        let rig = Rig::new();
        // The checkpoint the server installs. What it reports is the whole
        // store's, every tenant's, as a server procedure's is; held still
        // here, so what is compared is what the session hears of its graph.
        rig.graphs[&(1, 1)].set_checkpoint_hook(Some(Arc::new(|| {
            Ok(CheckpointReport { spilled: 0, segments: 0, resident: 0, tail: 0 })
        })));
        let mut admin = ready(&rig, "sadie", &[]);
        assert_eq!(admin.graph().coordinate(), (Realm(1), Namespace(1)), "it holds the default tenant's graph");
        let mut out = Vec::new();
        for round in 0..2 {
            if round == 1 && tenant_commits {
                let mut w = ready(&rig, "wendy", &[]);
                assert_eq!(run(&mut w, "CREATE (:DefaultTenantsCommit)").last().map(|r| r.0), Some(0x70));
            }
            out.extend(admin.feed(&run_msg("CALL engram.checkpoint()")).expect("run"));
            for call in snapshots {
                out.extend(admin.feed(&run_msg(call)).expect("run"));
                out.extend(admin.feed(&msg(0x0F, vec![])).expect("reset"));
            }
            out.extend(admin.feed(&msg(0x11, vec![map(&[])])).expect("begin"));
            out.extend(admin.feed(&msg(0x12, vec![])).expect("commit"));
        }
        let refusals = rig
            .audit
            .0
            .lock()
            .expect("lock")
            .iter()
            .filter(|(_, who, e)| who.as_deref() == Some("sadie") && matches!(e, AuditEvent::Denied { action, .. } if action == "READ"))
            .count();
        (out, refusals)
    };
    let ((quiet, _), (busy, refusals)) = (told(false), told(true));
    assert_eq!(quiet, busy, "what the administrator was told moved with the default tenant's commit");
    let r = replies(&busy);
    assert!(
        r.iter().all(|(_, m)| !m.contains_key("bookmark")),
        "a session bound to no graph was handed a bookmark: {r:?}"
    );
    // Each round's snapshot calls are refused by name, and nothing else is.
    let failures: Vec<&BTreeMap<String, Value>> = r.iter().filter(|(tag, _)| *tag == 0x7F).map(|(_, m)| m).collect();
    assert_eq!(failures.len(), 2 * snapshots.len(), "only the snapshot calls are refused: {r:?}");
    for m in failures {
        assert_eq!(code(m), "Neo.ClientError.Security.Forbidden", "{m:?}");
        assert!(message(m).contains("bound to no graph"), "refused, but not because it is bound to none: {m:?}");
    }
    // Every request was answered: a refused RUN's PULL is IGNORED, as after
    // any failure, until the RESET.
    assert!(r.iter().all(|(tag, _)| matches!(tag, 0x70 | 0x71 | 0x7E | 0x7F)), "every request was answered: {r:?}");
    assert_eq!(r.iter().filter(|(tag, _)| *tag == 0x7E).count(), 2 * snapshots.len(), "{r:?}");
    assert_eq!(refusals, 2 * snapshots.len(), "every refusal is on the record");
}

/// A `COMMIT` that decides its writes again after a policy change names what
/// they touched — the labels of the nodes they wrote — from the graph's own
/// dictionary, which it reads under the key view its commit runs under: the
/// server's store serves no read without one once its boot is done. So the
/// `COMMIT` publishes, or is refused by name, and the session is not ended
/// by a read with no view.
#[test]
fn a_commit_decided_again_reads_under_its_commits_key_view() {
    for (deny, publishes) in [("NeverWritten", true), ("Carried", false)] {
        let rig = Rig::new();
        let mut w = ready(&rig, "wendy", &[]);
        assert_eq!(run(&mut w, "CREATE (:Base:Carried {k: 1})").last().map(|r| r.0), Some(0x70));
        // The boot is done: from here on a store access with no key view is
        // refused, as the server's is.
        rig.store.require_key_views();
        assert_eq!(send(&mut w, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
        assert_eq!(run(&mut w, "MATCH (b:Base) SET b.k = 2").last().map(|r| r.0), Some(0x70));
        change_policy(&rig, |p| deny_writing_label(p, deny));
        let r = send(&mut w, 0x12, vec![]);
        if publishes {
            assert_eq!(r[0].0, 0x70, "a deny on a label it never wrote refused its COMMIT: {:?}", r[0].1);
        } else {
            assert_eq!(r[0].0, 0x7F, "a deny on a label it wrote did not refuse its COMMIT");
            assert_eq!(code(&r[0].1), "Neo.TransientError.Transaction.Outdated");
            assert!(message(&r[0].1).contains("`Carried`"), "the refusal names the label: {:?}", r[0].1);
        }
        let mut read = ready(&rig, "alice", &[]);
        let k = rows(&read.feed(&run_msg("MATCH (b:Base) RETURN b.k")).expect("read"));
        assert_eq!(k, vec![vec![Value::Int(if publishes { 2 } else { 1 })]], "deny {deny}");
    }
}

// ─── Verification off the session's thread (remediation plan H11) ──────────

fn logon_msg(principal: &str, password: &str) -> Vec<u8> {
    msg(
        0x6A,
        vec![map(&[("scheme", s_("basic")), ("principal", s_(principal)), ("credentials", s_(password))])],
    )
}

fn run_msg(q: &str) -> Vec<u8> {
    let mut b = msg(0x10, vec![Pack::Value(s_(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    b
}

/// A deferred session past HELLO, with `principal`'s LOGON handed over.
fn deferred(rig: &Rig, principal: &str, password: &str) -> (BoltServer, engram_bolt::PendingLogon) {
    let mut s = rig.session();
    s.set_deferred_logon(true);
    assert_eq!(hello(&mut s, &[]).0, 0x70);
    let out = s.feed(&logon_msg(principal, password)).expect("logon");
    assert!(out.is_empty(), "a deferred LOGON was answered before its verdict: {:?}", replies(&out));
    let pending = s.take_pending_logon().expect("the credential is handed to the server");
    (s, pending)
}

/// A session told to defer answers nothing of a LOGON — nor anything sent
/// behind it — until the server delivers the verdict on the credential it
/// took, and then answers them in order. A pre-5.1 HELLO, which carries the
/// credential itself, is answered with its own metadata the same way.
#[test]
fn a_deferred_logon_answers_nothing_until_its_verdict_is_delivered() {
    let rig = Rig::new();
    let mut s = rig.session();
    s.set_deferred_logon(true);
    assert_eq!(hello(&mut s, &[]).0, 0x70);
    let mut b = logon_msg("alice", "pw");
    b.extend(run_msg("RETURN 1"));
    let out = s.feed(&b).expect("logon and a statement behind it");
    assert!(out.is_empty(), "answered before its credential was verified: {:?}", replies(&out));
    assert!(!s.is_authenticated());
    let pending = s.take_pending_logon().expect("the credential is handed to the server");
    assert!(s.take_pending_logon().is_none(), "handed over once");
    assert!(s.feed(&[]).expect("feed").is_empty(), "nothing is answered while it waits");
    s.deliver_logon(pending.authenticate());
    let r = replies(&s.feed(&[]).expect("the verdict"));
    let tags: Vec<u8> = r.iter().map(|m| m.0).collect();
    assert_eq!(tags, vec![0x70, 0x70, 0x71, 0x70], "LOGON, then the RUN and PULL behind it: {r:?}");
    assert!(s.is_authenticated());

    let mut old = rig.session();
    old.set_deferred_logon(true);
    old.feed(&V50).expect("handshake");
    let out = old
        .feed(&msg(
            0x01,
            vec![map(&[("scheme", s_("basic")), ("principal", s_("alice")), ("credentials", s_("pw"))])],
        ))
        .expect("hello");
    assert!(out.is_empty(), "a pre-5.1 HELLO was answered before its credential was verified");
    let pending = old.take_pending_logon().expect("handed over");
    old.deliver_logon(pending.authenticate());
    let r = replies(&old.feed(&[]).expect("the verdict"));
    assert_eq!(r[0].0, 0x70, "{r:?}");
    assert!(r[0].1.contains_key("server"), "HELLO's own metadata: {r:?}");
}

/// A LOGON nothing could verify — no room to queue it — is refused with a
/// transient error and its connection closed, and is charged to no throttle.
/// A verdict for another session's LOGON answers nothing here.
#[test]
fn a_deferred_logon_nothing_could_verify_is_refused_as_transient() {
    let rig = Rig::new();
    let (mut s, pending) = deferred(&rig, "alice", "pw");
    let (_other, theirs) = deferred(&rig, "wendy", "pw");
    s.deliver_logon(theirs.authenticate());
    assert!(s.feed(&[]).expect("feed").is_empty(), "another session's verdict answered this LOGON");
    assert!(!s.is_authenticated());

    s.deliver_logon(pending.unattempted());
    let r = replies(&s.feed(&[]).expect("the verdict"));
    assert_eq!((r[0].0, code(&r[0].1)), (0x7F, engram_bolt::AUTHENTICATION_AT_CAPACITY.to_string()));
    assert!(s.closed(), "nothing was established, so the connection ends");
    // More refusals than the throttle frees, and the source is not throttled.
    for _ in 0..4 {
        let (mut s, pending) = deferred(&rig, "alice", "pw");
        s.deliver_logon(pending.unattempted());
        let _ = s.feed(&[]).expect("the verdict");
    }
    let (mut s, pending) = deferred(&rig, "alice", "pw");
    s.deliver_logon(pending.authenticate());
    let r = replies(&s.feed(&[]).expect("the verdict"));
    assert_eq!(r[0].0, 0x70, "a refusal nothing verified was charged to the throttle: {r:?}");
}

/// `retry_after_ms` of a FAILURE: when it says to try again.
fn retry_after(m: &BTreeMap<String, Value>) -> Option<i64> {
    match m.get("retry_after_ms") {
        Some(Value::Int(ms)) => Some(*ms),
        _ => None,
    }
}

/// A LOGON nothing could verify — no room to queue it, or its verification
/// ended without an answer — says when to retry, as a statement refused at a
/// limit does: its FAILURE carries `retry_after_ms`.
#[test]
fn a_logon_nothing_could_verify_says_when_to_retry() {
    let rig = Rig::new();
    let told = Some(i64::try_from(engram_bolt::AUTHENTICATION_RETRY_AFTER_MS).expect("fits"));
    for (why, verdict) in [
        ("no room to queue it", engram_bolt::PendingLogon::unattempted as fn(&engram_bolt::PendingLogon) -> engram_bolt::LogonVerdict),
        ("its verification ended without an answer", engram_bolt::PendingLogon::crashed),
    ] {
        let (mut s, pending) = deferred(&rig, "alice", "pw");
        s.deliver_logon(verdict(&pending));
        let r = replies(&s.feed(&[]).expect("the verdict"));
        assert_eq!((r[0].0, code(&r[0].1)), (0x7F, engram_bolt::AUTHENTICATION_AT_CAPACITY.to_string()), "{why}");
        assert_eq!(retry_after(&r[0].1), told, "{why}: {:?}", r[0].1);
    }
}

/// A LOGON refused because its source's LOGONs hold their share of the
/// authentication queue is refused with the same transient code as one that
/// finds the queue full, and says when to retry as that one does: its FAILURE
/// carries `retry_after_ms`, so a driver that backs off by the hint does not
/// retry into the same share at once.
#[test]
fn a_logon_refused_at_its_sources_share_says_when_to_retry() {
    let rig = Rig::new();
    let told = Some(i64::try_from(engram_bolt::AUTHENTICATION_RETRY_AFTER_MS).expect("fits"));
    let (mut s, pending) = deferred(&rig, "alice", "pw");
    s.deliver_logon(pending.at_source_share());
    let r = replies(&s.feed(&[]).expect("the verdict"));
    assert_eq!((r[0].0, code(&r[0].1)), (0x7F, engram_bolt::AUTHENTICATION_AT_CAPACITY.to_string()));
    assert_eq!(retry_after(&r[0].1), told, "{:?}", r[0].1);
}

/// An identity provider backing off until `until_ms` on the rig's clock:
/// every bearer token is refused as its provider being unavailable, told
/// what is left of the backoff, as the OpenID Connect authenticator tells
/// it.
struct BackingOff {
    until_ms: u64,
}

impl Authenticator for BackingOff {
    fn accepts(&self, c: &Credentials<'_>) -> bool {
        matches!(c, Credentials::Bearer { .. })
    }
    fn authenticate(&self, _: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
        Err(AuthError::ProviderUnavailable {
            retry_after_ms: self.until_ms.saturating_sub(now_ms).max(1),
        })
    }
}

/// A LOGON refused because its identity provider backs off says when to
/// retry: its FAILURE carries `retry_after_ms`, what is left of the
/// backoff — verified on the session's thread or handed over. Nothing about
/// the credential was decided, so however many are refused, none is charged
/// to the throttle.
#[test]
fn a_logon_refused_while_its_identity_provider_backs_off_says_when_to_retry() {
    let rig = Rig::new();
    let backoff: i64 = 30_000;
    let until_ms = rig.clock.load(Ordering::Relaxed) + backoff as u64;
    let mut sec = SessionSecurity::clone(&rig.security);
    // Ahead of the rig's own, so it takes every token; passwords go on.
    sec.authenticator = Arc::new(
        ChainAuthenticator::new()
            .with(Arc::new(BackingOff { until_ms }))
            .with(Arc::clone(&rig.security.authenticator)),
    );
    let sec = Arc::new(sec);
    let token = msg(0x6A, vec![map(&[("scheme", s_("bearer")), ("credentials", s_("bea:9999999999999"))])]);
    let session = |deferred: bool| {
        let mut s = rig.session();
        s.set_security(Arc::clone(&sec));
        s.set_deferred_logon(deferred);
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        s
    };
    let unavailable = "Neo.TransientError.Security.AuthProviderFailed".to_string();

    let mut s = session(false);
    let r = replies(&s.feed(&token).expect("logon"));
    assert_eq!((r[0].0, code(&r[0].1)), (0x7F, unavailable.clone()));
    let told = retry_after(&r[0].1);
    assert!(told.is_some_and(|ms| ms > 0 && ms <= backoff), "told {told:?}, not within the backoff: {:?}", r[0].1);
    assert_eq!(told, Some(backoff), "the whole backoff is left");
    assert!(s.closed());

    // Later in the backoff, and handed over to be verified: told what is
    // left of it.
    rig.advance(12_000);
    let mut s = session(true);
    assert!(s.feed(&token).expect("logon").is_empty(), "answered before its verdict");
    let pending = s.take_pending_logon().expect("handed over");
    s.deliver_logon(pending.authenticate());
    let r = replies(&s.feed(&[]).expect("the verdict"));
    assert_eq!((r[0].0, code(&r[0].1)), (0x7F, unavailable));
    assert_eq!(retry_after(&r[0].1), Some(backoff - 12_000), "{:?}", r[0].1);

    // More refusals than the throttle frees, and the source is not throttled.
    for _ in 0..3 {
        let mut s = session(false);
        let _ = s.feed(&token).expect("logon");
    }
    let mut s = session(false);
    let (tag, m) = logon(&mut s, "alice", "pw");
    assert_eq!(tag, 0x70, "a refusal for an unavailable provider was charged to the throttle: {m:?}");
}

/// A refusal whose audit record the trail would not take is told only that
/// the trail is unavailable, and not when the refusal it stands for said to
/// retry: an identity provider's backoff, or a full authentication queue's
/// second, is no word on when the trail takes records again. Sent beside
/// `AuditUnavailable`, it told the client to retry the trail at another
/// refusal's time.
#[test]
fn a_refusal_turned_into_audit_unavailable_carries_no_other_refusals_retry_time() {
    let rig = Rig::new();
    let until_ms = rig.clock.load(Ordering::Relaxed) + 30_000;
    let mut sec = SessionSecurity::clone(&rig.security);
    sec.authenticator = Arc::new(
        ChainAuthenticator::new()
            .with(Arc::new(BackingOff { until_ms }))
            .with(Arc::clone(&rig.security.authenticator)),
    );
    // Room at the check, none at the record: the race between the two.
    sec.audit = Arc::new(RefusesRecords);
    let sec = Arc::new(sec);
    let session = |deferred: bool| {
        let mut s = rig.session();
        s.set_security(Arc::clone(&sec));
        s.set_deferred_logon(deferred);
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        s
    };
    let token = msg(0x6A, vec![map(&[("scheme", s_("bearer")), ("credentials", s_("bea:9999999999999"))])]);
    let mut s = session(false);
    let provider = replies(&s.feed(&token).expect("logon")).remove(0);
    let mut s = session(true);
    assert!(s.feed(&logon_msg("alice", "pw")).expect("logon").is_empty());
    let pending = s.take_pending_logon().expect("handed over");
    s.deliver_logon(pending.unattempted());
    let queue = replies(&s.feed(&[]).expect("the verdict")).remove(0);
    for (why, (tag, m)) in [("the provider's backoff", provider), ("the full queue's second", queue)] {
        assert_eq!((tag, code(&m)), (0x7F, AUDIT_UNAVAILABLE.to_string()), "{why}: {m:?}");
        assert_eq!(retry_after(&m), None, "{why} was told beside the trail's unavailability: {m:?}");
    }
}

/// What a LOGON's authenticator is told of where the LOGON came from is what
/// the login throttle counts it as: an IPv6 peer by its /64, an IPv4 peer a
/// dual-stack listener reports in IPv6 form by its IPv4 address. Told the
/// whole address, a local account's record of the addresses it logged on
/// from lost its owner at each address her host rotated to within its /64,
/// and the account-wide lock met her there as a stranger.
#[test]
fn an_authenticator_is_told_the_source_the_throttle_counts() {
    /// Records the source each LOGON is verified from, and refuses it.
    struct Sources(Mutex<Vec<String>>);
    impl Authenticator for Sources {
        fn accepts(&self, c: &Credentials<'_>) -> bool {
            matches!(c, Credentials::Basic { .. })
        }
        fn authenticate(&self, _: &Credentials<'_>, _: u64) -> Result<Principal, AuthError> {
            Err(AuthError::Unauthenticated)
        }
        fn authenticate_from(&self, _: &Credentials<'_>, source: &str, _: u64) -> Result<Principal, AuthError> {
            self.0.lock().expect("lock").push(source.to_string());
            Err(AuthError::Unauthenticated)
        }
    }
    let rig = Rig::new();
    let seen = Arc::new(Sources(Mutex::new(Vec::new())));
    let mut sec = SessionSecurity::clone(&rig.security);
    sec.authenticator = Arc::new(ChainAuthenticator::new().with(Arc::clone(&seen) as Arc<dyn Authenticator>));
    let sec = Arc::new(sec);
    for (peer, deferred) in [("2001:db8:7:8::a", false), ("2001:db8:7:8:ffff::b", true), ("::ffff:10.0.0.9", false)] {
        let mut s = rig.session();
        s.set_security(Arc::clone(&sec));
        s.set_peer_addr(peer.into());
        s.set_deferred_logon(deferred);
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        let out = s.feed(&logon_msg("someone", "pw")).expect("logon");
        if deferred {
            assert!(out.is_empty());
            let pending = s.take_pending_logon().expect("handed over");
            s.deliver_logon(pending.authenticate());
            let _ = s.feed(&[]).expect("the verdict");
        }
    }
    assert_eq!(
        *seen.0.lock().expect("lock"),
        vec!["2001:db8:7:8::/64".to_string(), "2001:db8:7:8::/64".to_string(), "10.0.0.9".to_string()],
        "the authenticator was told another source than the throttle counts"
    );
}

/// The throttle is asked again when a deferred credential is verified: of
/// LOGONs handed over together, all before any failed, those verified after
/// the failures the throttle frees are refused as throttled rather than
/// verified.
#[test]
fn logons_handed_over_together_are_throttled_as_their_failures_count() {
    let rig = Rig::new();
    let pending: Vec<_> = (0..5).map(|_| deferred(&rig, "alice", "wrong")).collect();
    let codes: Vec<String> = pending
        .into_iter()
        .map(|(mut s, p)| {
            s.deliver_logon(p.authenticate());
            code(&replies(&s.feed(&[]).expect("the verdict"))[0].1)
        })
        .collect();
    let unauthorized = "Neo.ClientError.Security.Unauthorized".to_string();
    let limited = "Neo.ClientError.Security.AuthenticationRateLimit".to_string();
    assert_eq!(
        codes,
        vec![unauthorized.clone(), unauthorized.clone(), unauthorized, limited.clone(), limited],
        "the throttle frees two failures and blocks after the third"
    );
}

/// Every connection behind one address — a NAT, a load balancer, one host
/// serving several tenants' clients — shares a source, and the throttle once
/// backed off per source for every account: four failed logins by one
/// tenant's user delayed every other tenant's LOGON from that address. A
/// failure is now charged to its source and the account it claimed together,
/// so a neighbour's failures delay only the neighbour; the source's own
/// backoff counts the ACCOUNTS it has failed against — credential stuffing —
/// and even then holds back no account that has logged on from it.
#[test]
fn a_neighbours_failed_logins_do_not_delay_another_tenants_logon() {
    let rig = Rig::new();
    // Realm 1's alice has logged on from this address before.
    let _earlier = ready(&rig, "alice", &[]);
    // Realm 2's tess fails from the same address, far past what the
    // throttle frees, and no time passes.
    for _ in 0..8 {
        let mut s = rig.session();
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        assert_eq!(logon(&mut s, "tess", "wrong").0, 0x7F);
    }
    // Realm 1 logs on at once: alice, and wendy, who never has from here.
    for who in ["alice", "wendy"] {
        let mut s = rig.session();
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        let (tag, m) = logon(&mut s, who, "pw");
        assert_eq!(tag, 0x70, "{who}'s LOGON was delayed by another tenant's failed logins: {m:?}");
    }
    // The neighbour's own guesses still back off: inside her backoff even
    // tess's right password is refused, before it is looked at.
    let mut s = rig.session();
    assert_eq!(hello(&mut s, &[]).0, 0x70);
    let (tag, m) = logon(&mut s, "tess", "pw");
    assert_eq!((tag, code(&m)), (0x7F, "Neo.ClientError.Security.AuthenticationRateLimit".to_string()));
    // A source failing against account after account is stuffing, and is
    // held back for every account it has not logged on: `multi` has never
    // logged on from here. alice has, and is not held back.
    for who in ["u1", "u2", "u3"] {
        let mut s = rig.session();
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        assert_eq!(logon(&mut s, who, "wrong").0, 0x7F);
    }
    let mut s = rig.session();
    assert_eq!(hello(&mut s, &[]).0, 0x70);
    let (tag, m) = logon(&mut s, "multi", "pw");
    assert_eq!(
        (tag, code(&m)),
        (0x7F, "Neo.ClientError.Security.AuthenticationRateLimit".to_string()),
        "a source that failed against three accounts was not held back for a fourth"
    );
    let mut s = rig.session();
    assert_eq!(hello(&mut s, &[]).0, 0x70);
    let (tag, m) = logon(&mut s, "alice", "pw");
    assert_eq!(tag, 0x70, "an account known good from the source was held to its block: {m:?}");
}

/// A token is throttled under the subject it claims, as its authenticator
/// reads it before verifying it, the way a password is under its name
/// (remediation plan G4). A token once claimed nobody, so it was held back
/// with its source: a neighbour's three bad tokens from a shared address
/// held back every token logon from it. Now they hold back what they
/// claimed, a subject never logged on from there, and a token that claims
/// nobody — never a subject that has.
#[test]
fn a_neighbours_bad_tokens_do_not_delay_another_tenants_token_logon() {
    let rig = Rig::new();
    let token_logon = |token: &str| {
        let mut s = rig.session();
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        send(&mut s, 0x6A, vec![map(&[("scheme", s_("bearer")), ("credentials", s_(token))])]).remove(0)
    };
    // bob's token has logged on from this address before.
    drop(bearer(&rig, "bob:2000000"));
    // The neighbour's tokens fail, each claiming a subject of its own, far
    // past what the throttle frees, and no time passes.
    for i in 0..8 {
        assert_eq!(token_logon(&format!("ghost-{i}:never")).0, 0x7F);
    }
    let (tag, m) = token_logon("bob:2000000");
    assert_eq!(tag, 0x70, "bob's token LOGON was delayed by another tenant's bad tokens: {m:?}");
    // The source failed against account after account, so it is held back
    // for a subject that has never logged on from it, and for a token that
    // claims nobody.
    let limited = "Neo.ClientError.Security.AuthenticationRateLimit".to_string();
    for token in ["carol:2000000", "no-subject-here"] {
        let (tag, m) = token_logon(token);
        assert_eq!((tag, code(&m)), (0x7F, limited.clone()), "{token} was not held back with its source");
    }
}

/// A token's claim is read before the token is verified, so a token that
/// does not verify can claim anyone's subject. Failures under a token's
/// claim once backed its subject off everywhere, as a password's name is
/// for spraying: a neighbour sending a few such tokens from its own address
/// had another tenant's token user refused at every address the user had
/// not logged on from. A signature cannot be guessed, so the claim now backs
/// off only where it failed.
#[test]
fn a_neighbours_forged_tokens_naming_a_subject_do_not_delay_it_from_another_address() {
    let rig = Rig::new();
    let token_logon = |from: &str, token: &str| {
        let mut s = rig.session();
        s.set_peer_addr(from.into());
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        send(&mut s, 0x6A, vec![map(&[("scheme", s_("bearer")), ("credentials", s_(token))])]).remove(0)
    };
    // From the neighbour's address, tokens that claim bob and do not verify,
    // far past what the throttle frees, and no time passes.
    for _ in 0..8 {
        assert_eq!(token_logon("10.6.6.6", "bob:forged").0, 0x7F);
    }
    // bob, from an address he has never logged on from.
    let (tag, m) = token_logon("10.0.0.8", "bob:2000000");
    assert_eq!(tag, 0x70, "bob's token LOGON from a new address was delayed by tokens forged elsewhere: {m:?}");
    // Where the forgeries were made, his claim backs off.
    let (tag, m) = token_logon("10.6.6.6", "bob:2000000");
    assert_eq!((tag, code(&m)), (0x7F, "Neo.ClientError.Security.AuthenticationRateLimit".to_string()));
}

/// At an address a token user shares with a neighbour, the neighbour's
/// tokens that claim her subject and do not verify once backed her off
/// there: each was charged to her claim at the address, and cleared the
/// mark that she had logged on from it. A signature cannot be guessed, so a
/// token that verified nothing is not hers, and her LOGON from the address
/// she logs on from is not held back by them. The flood is still bounded:
/// tokens forged under subject after subject hold the address back for a
/// subject never logged on from it, and for a token that claims nobody.
#[test]
fn a_shared_address_cannot_back_off_a_token_user_by_forging_her_claim() {
    let rig = Rig::new();
    let token_logon = |token: &str| {
        let mut s = rig.session();
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        send(&mut s, 0x6A, vec![map(&[("scheme", s_("bearer")), ("credentials", s_(token))])]).remove(0)
    };
    // bea's token has logged on from this address before.
    drop(bearer(&rig, "bea:2000000"));
    // A neighbour at the same address sends tokens that claim bea and do not
    // verify, far past what the throttle frees, and no time passes.
    for _ in 0..8 {
        assert_eq!(token_logon("bea:forged").0, 0x7F);
    }
    let (tag, m) = token_logon("bea:2000000");
    assert_eq!(tag, 0x70, "bea was backed off at her own address by tokens forged under her claim: {m:?}");
    for i in 0..3 {
        assert_eq!(token_logon(&format!("ghost-{i}:forged")).0, 0x7F);
    }
    let limited = "Neo.ClientError.Security.AuthenticationRateLimit".to_string();
    for token in ["carol:2000000", "no-subject-here"] {
        let (tag, m) = token_logon(token);
        assert_eq!((tag, code(&m)), (0x7F, limited.clone()), "{token} was not held back with its source");
    }
    let (tag, m) = token_logon("bea:2000000");
    assert_eq!(tag, 0x70, "bea was held back with a source flooded by forgeries: {m:?}");
}

/// A client certificate is throttled under the identity its transport
/// verified — its SPIFFE ID, else its subject, else its key — as a password
/// is under its name. A certificate once claimed nobody, so it was held back
/// with its source: a neighbour's failures at a shared address — wrong
/// passwords, or certificates no binding matches — held back every
/// certificate logon from it, for as long as the neighbour kept failing. Now
/// a certificate that has logged on from the address answers there only to
/// failures under its own identity; one that never has is still held back
/// with the source.
#[test]
fn a_neighbours_unbound_certificates_do_not_delay_another_tenants_certificate_logon() {
    use engram_authz::{CertBinding, CertMatch, CertificateAuthenticator, PeerCert};
    let rig = Rig::new();
    let cert = |spiffe: Option<&str>, dn: &str, key: u8| PeerCert {
        subject_dn: dn.into(),
        san_uris: spiffe.map(str::to_string).into_iter().collect(),
        spki_sha256: [key; 32],
        root_spki_sha256: None,
        administrative: false,
        not_after_ms: None,
        chain_serials: Vec::new(),
    };
    let binding = |matches: CertMatch, subject: &str| CertBinding {
        matches,
        subject: subject.into(),
        realms: [Realm(1)].into_iter().collect(),
        roles: ["reader".to_string()].into_iter().collect(),
        strong: false,
    };
    let certificates = CertificateAuthenticator::new(vec![
        binding(CertMatch::Spiffe("spiffe://one.test/svc".into()), "svc-one"),
        binding(CertMatch::SubjectDn("CN=svc-two".into()), "svc-two"),
    ]);
    let sec = Arc::new(SessionSecurity {
        authenticator: Arc::new(
            ChainAuthenticator::new()
                .with(Arc::clone(&rig.security.authenticator))
                .with(Arc::new(certificates)),
        ),
        ..SessionSecurity::clone(&rig.security)
    });
    let cert_logon = |peer: PeerCert| {
        let mut s = rig.session();
        s.set_security(Arc::clone(&sec));
        s.set_transport(true, false);
        s.set_peer_identity(Some(peer));
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        send(&mut s, 0x6A, vec![map(&[("scheme", s_("none"))])]).remove(0)
    };
    // svc-one's certificate has logged on from this address before.
    let one = || cert(Some("spiffe://one.test/svc"), "CN=svc-one", 1);
    let (tag, m) = cert_logon(one());
    assert_eq!(tag, 0x70, "svc-one logs on: {m:?}");
    // The neighbour's certificates, each verified and each bound to nothing,
    // fail from the same address far past what the throttle frees, and so do
    // its passwords. No time passes.
    for i in 0..4u8 {
        assert_eq!(cert_logon(cert(Some(&format!("spiffe://two.test/ghost-{i}")), "CN=ghost", 100 + i)).0, 0x7F);
        let mut s = rig.session();
        s.set_security(Arc::clone(&sec));
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        assert_eq!(logon(&mut s, &format!("ghost-{i}"), "wrong").0, 0x7F);
    }
    let (tag, m) = cert_logon(one());
    assert_eq!(tag, 0x70, "svc-one's certificate LOGON was delayed by another tenant's failures: {m:?}");
    // A certificate that has never logged on from the address is held back
    // with its source.
    let (tag, m) = cert_logon(cert(None, "CN=svc-two", 2));
    assert_eq!(
        (tag, code(&m)),
        (0x7F, "Neo.ClientError.Security.AuthenticationRateLimit".to_string()),
        "a certificate never logged on from a source that failed against many identities was not held back"
    );
}

/// A stranger who knows a local account's name, failing from another
/// address past the lockout, once locked the account out of every address,
/// its owner's included. The session hands the authenticator the address a
/// LOGON came from, and an address the account has logged on from answers to
/// its own failures there alone; the stranger's address stays locked.
#[test]
fn a_strangers_failures_elsewhere_do_not_lock_a_local_account_out_of_its_own_address() {
    let rig = Rig::new();
    drop(ready(&rig, "wendy", &[]));
    let from_the_stranger = |password: &str| {
        let mut s = rig.session();
        s.set_peer_addr("10.6.6.6".into());
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        logon(&mut s, "wendy", password)
    };
    for _ in 0..Lockout::default().after_failures + 2 {
        assert_eq!(from_the_stranger("guess").0, 0x7F);
        // Past the throttle's backoff, so the lockout alone decides.
        rig.advance(60_000);
    }
    drop(ready(&rig, "wendy", &[]));
    let (tag, m) = from_the_stranger("pw");
    assert_eq!((tag, code(&m)), (0x7F, "Neo.ClientError.Security.Unauthorized".to_string()), "{m:?}");
}

/// A stranger failing as a local account from another address backs its name
/// off everywhere it has not logged on from. Its owner, at the address she
/// logs on from, was spared that backoff only until she mistyped there once:
/// then she was held to it, and since only a success clears it, the stranger
/// kept her out for as long as he kept failing. After one typo she still
/// answers at her own address to her own failures there.
#[test]
fn a_strangers_failures_elsewhere_do_not_hold_a_local_account_back_at_its_own_address_after_a_typo() {
    let rig = Rig::new();
    drop(ready(&rig, "wendy", &[]));
    let from = |addr: &str, password: &str| {
        let mut s = rig.session();
        s.set_peer_addr(addr.into());
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        logon(&mut s, "wendy", password)
    };
    // Each of the stranger's failures waits out the backoff before it, so
    // each is counted, and the last leaves the name backed off for seconds.
    for _ in 0..8 {
        rig.advance(60_000);
        assert_eq!(from("10.6.6.6", "guess").0, 0x7F);
    }
    let (tag, m) = from("10.0.0.7", "typo");
    assert_eq!((tag, code(&m)), (0x7F, "Neo.ClientError.Security.Unauthorized".to_string()), "{m:?}");
    let (tag, m) = from("10.0.0.7", "pw");
    assert_eq!(tag, 0x70, "one typo at her own address held her to a stranger's failures elsewhere: {m:?}");
    assert_eq!(from("10.6.6.6", "pw").0, 0x7F, "the stranger's address was let through");
}

/// An account its failures had locked was refused on the session's thread,
/// before any key stretching, while an unknown one was handed over and
/// verified against the decoy: the time a refusal took told a locked account
/// from a name that does not exist (remediation plan M7). A locked account's
/// LOGON is handed over as an unknown one's is, and refused there after the
/// decoy's key stretching, with the same answer.
#[test]
fn a_locked_accounts_logon_is_handed_over_and_refused_as_an_unknown_ones_is() {
    let rig = Rig::new();
    for _ in 0..Lockout::default().after_failures {
        let mut s = rig.session();
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        assert_eq!(logon(&mut s, "wendy", "wrong").0, 0x7F);
        // Past the throttle's backoff, so the lockout alone decides.
        rig.advance(60_000);
    }
    for who in ["wendy", "nobody"] {
        let (mut s, pending) = deferred(&rig, who, "pw");
        s.deliver_logon(pending.authenticate());
        let r = replies(&s.feed(&[]).expect("the verdict"));
        assert_eq!(
            (r[0].0, code(&r[0].1), message(&r[0].1)),
            (0x7F, "Neo.ClientError.Security.Unauthorized".to_string(), "authentication failed".to_string()),
            "{who}: {r:?}"
        );
    }
}

/// Before LOGON succeeds, a message is held to 64 KiB and to 4,096 decoded
/// values (remediation plan M6). The cap a session works under is 64 MiB,
/// and before authentication it was the same: a HELLO of one-byte integers
/// decoded to about 64 million values, each tens of bytes in memory —
/// gigabytes, from a peer nobody had identified. After LOGON the usual cap
/// applies, and after LOGOFF the small one again.
#[test]
fn a_preauth_hello_beyond_a_small_cap_is_refused_before_decoding() {
    let rig = Rig::new();
    // Bytes: a HELLO past 64 KiB is refused while it is still arriving —
    // before it is whole, so before anything decodes it.
    let mut s = rig.session();
    s.feed(&V54).expect("handshake");
    let mut unfinished = Vec::new();
    for _ in 0..2 {
        unfinished.extend_from_slice(&0xFFFFu16.to_be_bytes());
        unfinished.extend(std::iter::repeat_n(0x01u8, 0xFFFF));
    }
    let e = s.feed(&unfinished).expect_err("128 KiB of a message before authentication was buffered");
    assert!(e.to_string().contains("before authentication"), "the refusal does not name its cap: {e}");

    // Values: 5,000 one-byte integers are 5 KiB, and refused as they decode,
    // past the 4,096th — the message is whole, so it is answered by name.
    let many = Value::List((0..5_000).map(|i| Value::Int(i % 100)).collect::<Vec<_>>().into());
    let mut s = rig.session();
    s.feed(&V54).expect("handshake");
    let r = replies(&s.feed(&chunked(0x01, vec![map(&[("user_agent", s_("test/1")), ("padding", many.clone())])])).expect("hello"));
    assert_eq!(r.first().map(|m| m.0), Some(0x7F), "a HELLO of 5,000 values was answered: {r:?}");
    assert_eq!(code(&r[0].1), "Neo.ClientError.Request.Invalid");
    assert!(
        matches!(r[0].1.get("message"), Some(Value::Str(m)) if m.contains("4096 values")),
        "the refusal does not name its cap: {r:?}"
    );
    assert!(s.closed(), "nothing was established, so the connection ends");

    // After LOGON, the usual cap: 100 KiB and 10,000 values are answered.
    let mut s = ready(&rig, "alice", &[]);
    let big = "x".repeat(100 * 1024);
    let ints = Value::List((0..10_000).map(|i| Value::Int(i % 100)).collect::<Vec<_>>().into());
    let mut b = chunked(
        0x10,
        vec![
            Pack::Value(s_("RETURN size($xs) AS n, size($big) AS b")),
            map(&[("xs", ints), ("big", s_(&big))]),
            map(&[]),
        ],
    );
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    let r = replies(&s.feed(&b).expect("run"));
    assert_eq!(r.first().map(|m| m.0), Some(0x70), "an authenticated session was held to the small cap: {r:?}");

    // After LOGOFF the session is unauthenticated again, and so is held to it.
    assert_eq!(replies(&s.feed(&msg(0x6B, vec![])).expect("logoff"))[0].0, 0x70);
    let r = replies(
        &s.feed(&chunked(
            0x6A,
            vec![map(&[("scheme", s_("basic")), ("principal", s_("alice")), ("credentials", s_("pw")), ("padding", many)])],
        ))
        .expect("logon"),
    );
    assert_eq!(r.first().map(|m| (m.0, code(&m.1))), Some((0x7F, "Neo.ClientError.Request.Invalid".to_string())), "{r:?}");
}

/// What is sent behind a LOGON being verified is bounded like an unassembled
/// message.
/// A LOGON whose session ended while its credential waited to be verified
/// — the connection closed, the wire refused what followed it, or the
/// session was dropped after a panic — is not verified at all: no key
/// stretching or provider round trip for a connection that is gone, and
/// nothing charged to the throttle for it. A connection's unauthenticated
/// slot is freed as it closes, so connect, LOGON and close would otherwise
/// put any number of credentials in front of the threads that verify,
/// whatever share of the connections its source may hold.
#[test]
fn a_logon_whose_session_has_ended_is_not_verified() {
    let rig = Rig::new();
    let counting = Arc::new(Counting(Arc::clone(&rig.security.authenticator), AtomicU64::new(0)));
    let mut sec = SessionSecurity::clone(&rig.security);
    sec.authenticator = Arc::clone(&counting) as Arc<dyn Authenticator>;
    let sec = Arc::new(sec);
    let handed_over = |password: &str| {
        let mut s = rig.session();
        s.set_security(Arc::clone(&sec));
        s.set_deferred_logon(true);
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        assert!(s.feed(&logon_msg("alice", password)).expect("logon").is_empty());
        let pending = s.take_pending_logon().expect("handed over");
        (s, pending)
    };
    let mut gone = Vec::new();
    for _ in 0..4 {
        let (s, pending) = handed_over("wrong");
        drop(s);
        gone.push(pending);
    }
    // Refused at the wire for what it sent behind its LOGON, and dropped.
    let (mut s, pending) = handed_over("wrong");
    s.set_max_message_bytes(1024);
    assert!(s.feed(&[0u8; 2048]).is_err());
    drop(s);
    gone.push(pending);
    for pending in &gone {
        let _ = pending.authenticate();
    }
    assert_eq!(counting.1.load(Ordering::Relaxed), 0, "a LOGON whose session had ended was verified");
    // Nothing was charged for them: more than the throttle frees, and alice
    // logs on.
    let (mut s, pending) = handed_over("pw");
    s.deliver_logon(pending.authenticate());
    let r = replies(&s.feed(&[]).expect("the verdict"));
    assert_eq!(r[0].0, 0x70, "a LOGON whose session had ended was charged to the throttle: {r:?}");
    assert_eq!(counting.1.load(Ordering::Relaxed), 1);
}

#[test]
fn what_waits_behind_a_logon_being_verified_is_bounded() {
    let rig = Rig::new();
    let (mut s, _pending) = deferred(&rig, "alice", "pw");
    s.set_max_message_bytes(1024);
    assert!(s.feed(&[0u8; 512]).is_ok());
    assert!(s.feed(&[0u8; 1024]).is_err(), "a client buffered without limit behind its LOGON");
}

/// A driver re-authenticating a pooled connection — user switching, or a
/// token rotated by its auth manager — sends LOGOFF and LOGON in front of its
/// next RUN and PULL without waiting for either answer. What it sends behind
/// such a LOGON is that next request, decoded only once the LOGON succeeds,
/// so it is held to the session's usual cap while the credential is verified
/// — not the pre-authentication one (remediation plan M6), which refused an
/// ordinary `UNWIND $batch` past 64 KiB and dropped the connection. Behind a
/// connection's first LOGON the small cap still holds: nothing has been
/// established there, and no driver queues a request behind it.
#[test]
fn a_run_queued_behind_a_logon_after_logoff_is_held_to_the_usual_cap() {
    let rig = Rig::new();
    let big = "x".repeat(100 * 1024);
    let batch = |b: &str| {
        let mut out = chunked(
            0x10,
            vec![Pack::Value(s_("RETURN size($big) AS n")), map(&[("big", s_(b))]), map(&[])],
        );
        out.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
        out
    };
    // Behind a first LOGON, 100 KiB is refused.
    let (mut first, _pending) = deferred(&rig, "alice", "pw");
    let e = first.feed(&batch(&big)).expect_err("100 KiB was buffered behind a first LOGON being verified");
    assert!(e.to_string().contains("before authentication"), "{e}");

    // A deferred session that has logged on, then LOGOFF, LOGON and a 100 KiB
    // RUN in one write.
    let (mut s, pending) = deferred(&rig, "alice", "pw");
    s.deliver_logon(pending.authenticate());
    assert_eq!(replies(&s.feed(&[]).expect("the verdict"))[0].0, 0x70, "alice logs on");
    let mut bytes = msg(0x6B, vec![]);
    bytes.extend(logon_msg("alice", "pw"));
    bytes.extend(batch(&big));
    let r = replies(&s.feed(&bytes).unwrap_or_else(|e| {
        panic!("a RUN queued behind a LOGON after LOGOFF was held to the pre-authentication cap: {e}")
    }));
    assert_eq!(r.iter().map(|m| m.0).collect::<Vec<_>>(), vec![0x70], "only LOGOFF is answered before the verdict");
    let pending = s.take_pending_logon().expect("the LOGON is handed over");
    s.deliver_logon(pending.authenticate());
    let r = replies(&s.feed(&[]).expect("the verdict"));
    assert_eq!(
        r.iter().map(|m| m.0).collect::<Vec<_>>(),
        vec![0x70, 0x70, 0x71, 0x70],
        "LOGON, then the RUN behind it: {r:?}"
    );
}

// ─── Limits that outlive a session (remediation plan M37) ──────────────────

/// A principal's limits belong to the principal, not to its session: a
/// principal in debt for the rows it was returned that logs off and on
/// again — on the same connection or another — is still in debt, however
/// many other identities logged on meanwhile. The tally was once forgotten
/// at the limiter's cap as soon as nothing of its principal was running, so
/// enough other identities, which one tenant can mint, wiped the debt.
#[test]
fn logging_off_and_on_again_does_not_reset_a_principals_limits() {
    let rig = Rig::new();
    let sec = Arc::new(SessionSecurity {
        limits: Some(Arc::new(engram_authz::Limiter::new(engram_authz::LimitConfig {
            rows_per_sec: 100,
            rows_burst: 100,
            // One tally a shard: every other identity that lands on alice's
            // shard is the one that would push her out.
            tracked: 16,
            ..engram_authz::LimitConfig::default()
        }))),
        ..SessionSecurity::clone(&rig.security)
    });
    let session = |token: &str| {
        let mut s = rig.session();
        s.set_security(Arc::clone(&sec));
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        let r = send(&mut s, 0x6A, vec![map(&[("scheme", s_("bearer")), ("credentials", s_(token))])]);
        assert_eq!(r[0].0, 0x70, "{token} logs on: {:?}", r[0].1);
        s
    };
    const LIMITED: &str = "Neo.TransientError.General.RateLimitExceeded";
    let first_code = |r: &[(u8, BTreeMap<String, Value>)]| match r.first() {
        Some((0x7F, m)) => Some(code(m)),
        _ => None,
    };
    // A thousand rows against an allowance of a hundred: the statement
    // finishes, and alice owes nine seconds of rows. The clock stands still.
    let mut s = session("alice:2000000");
    assert_eq!(first_code(&run(&mut s, "UNWIND range(1, 1000) AS i RETURN i")), None);
    assert_eq!(first_code(&run(&mut s, "RETURN 1")).as_deref(), Some(LIMITED), "alice is in debt");
    reset(&mut s);
    assert_eq!(send(&mut s, 0x6B, vec![])[0].0, 0x70, "LOGOFF");

    // A crowd of other identities, each running a statement.
    for i in 0..200 {
        let mut other = session(&format!("crowd-{i}:2000000"));
        assert_eq!(first_code(&run(&mut other, "RETURN 1")), None, "crowd-{i} is not in debt");
    }

    // Alice again, on the connection she logged off and on another: in debt.
    let r = send(&mut s, 0x6A, vec![map(&[("scheme", s_("bearer")), ("credentials", s_("alice:2000000"))])]);
    assert_eq!(r[0].0, 0x70, "alice logs on again: {:?}", r[0].1);
    assert_eq!(
        first_code(&run(&mut s, "RETURN 1")).as_deref(),
        Some(LIMITED),
        "logging off and on again, with other identities between, forgave alice's row debt"
    );
    let mut again = session("alice:2000000");
    assert_eq!(first_code(&run(&mut again, "RETURN 1")).as_deref(), Some(LIMITED), "on a new connection too");
    // Repaid, she runs.
    rig.advance(9_000);
    assert_eq!(first_code(&run(&mut again, "RETURN 1")), None, "the debt repaid");
}

/// A session bound to no graph — a tenant's administrator, a key
/// administrator — is held to the limits of the realm it acts in
/// (remediation plan M37): its tenant's, or the server's when it belongs to
/// no one tenant. Never the realm of the placeholder graph it holds, which is
/// the default coordinate, a real tenant's: charged there, another tenant's
/// administrators spent that tenant's allowance, and the tenant at its own
/// rate had every other tenant's administrators, and the server's, refused.
#[test]
fn a_session_bound_to_no_graph_is_held_to_the_limits_of_the_realm_it_acts_in() {
    let rig = Rig::new();
    // Realm 1's reader, realm 2's administrator — who reads nothing, so binds
    // no graph and acts in realm 2 — and the server's key administrator.
    let rng = DeterministicKeyRng::from_seed(11);
    let acct = |s: &str, roles: &[&str], realms: &[u32]| LocalAccount {
        subject: s.into(),
        verifier: hash_password("pw", &rng, CHEAP).expect("hash"),
        realms: realms.iter().map(|r| Realm(*r)).collect(),
        roles: roles.iter().map(|r| r.to_string()).collect(),
        disabled: false,
    };
    let accounts = vec![
        acct("alice", &["reader"], &[1]),
        acct("tara", &["tenant_admin:2"], &[2]),
        acct("kira", &["key_admin"], &[]),
    ];
    let local = LocalAuthenticator::with_kdf(accounts, Lockout::default(), &rng, CHEAP);
    let sec = Arc::new(SessionSecurity {
        authenticator: Arc::new(local),
        limits: Some(Arc::new(engram_authz::Limiter::new(engram_authz::LimitConfig {
            statements_per_sec: 0,
            statement_burst: 0,
            rows_per_sec: 0,
            rows_burst: 0,
            concurrent_statements: 0,
            realm_statements_per_sec: 1,
            realm_statement_burst: 3,
            realm_rows_per_sec: 0,
            realm_rows_burst: 0,
            realm_concurrent_statements: 0,
            ..engram_authz::LimitConfig::default()
        }))),
        ..SessionSecurity::clone(&rig.security)
    });
    let session = |who: &str| {
        let mut s = rig.session();
        s.set_security(Arc::clone(&sec));
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        let (tag, m) = logon(&mut s, who, "pw");
        assert_eq!(tag, 0x70, "{who} logs on: {m:?}");
        s
    };
    // Whatever the statement is answered with, it was admitted unless the
    // answer is the rate limit's; a failure is RESET for the next.
    let limited = |s: &mut BoltServer| {
        let r = run(s, "RETURN 1");
        match r.first() {
            Some((0x7F, m)) => {
                let c = code(m);
                let realm = matches!(m.get("message"), Some(Value::Str(t)) if t.contains("realm statements"));
                reset(s);
                c == "Neo.TransientError.General.RateLimitExceeded" && realm
            }
            _ => false,
        }
    };
    // Realm 2's administrator spends realm 2's allowance and is refused
    // there, at its realm's rate.
    let mut tara = session("tara");
    assert_eq!(tara.acts_in(), Some(Realm(2)), "a tenant's administrator acts in its tenant's realm");
    for i in 0..3 {
        assert!(!limited(&mut tara), "realm 2's administrator was refused its statement {i}, inside its realm's burst");
    }
    assert!(limited(&mut tara), "realm 2's administrator ran past its realm's burst");
    // Realm 1 has its whole allowance: none of it was spent by realm 2.
    let mut alice = session("alice");
    for i in 0..3 {
        assert!(
            !limited(&mut alice),
            "realm 1's statement {i} was refused: another tenant's administrator spent realm 1's allowance"
        );
    }
    assert!(limited(&mut alice), "realm 1 ran past its realm's burst");
    // The server's key administrator belongs to no tenant, and is held to
    // the server's realm: realm 1 at its rate refuses it nothing.
    let mut kira = session("kira");
    assert_eq!(kira.acts_in(), Some(engram_authz::SYSTEM_REALM));
    assert!(!limited(&mut kira), "the server's key administrator was refused at a tenant's rate");
}

/// LOGOFF gives no place under the connection caps back (remediation plan
/// M41): the connection is still open, and is held for the principal and the
/// realm that logged it on until it logs on again — as anyone — or closes.
/// It once gave its place back at LOGOFF and was counted by nothing after:
/// log on, log off, open the next, and one principal or one realm held as
/// many connections as it liked.
#[test]
fn a_logged_off_connection_keeps_its_place_until_it_logs_on_again_or_closes() {
    let rig = Rig::new();
    let caps = engram_authz::ConnectionCaps::new(1, 0);
    let capped = || {
        let mut s = rig.session();
        s.set_connection_caps(Arc::clone(&caps));
        assert_eq!(hello(&mut s, &[]).0, 0x70);
        s
    };
    let logoff = |s: &mut BoltServer| assert_eq!(send(s, 0x6B, vec![])[0].0, 0x70, "LOGOFF");
    let mut first = capped();
    assert_eq!(logon(&mut first, "alice", "pw").0, 0x70);
    logoff(&mut first);
    assert_eq!(caps.held_by_realm(Realm(1)), 1, "a logged-off connection gave its realm's place back");
    // alice's place is still the logged-off connection's.
    let mut second = capped();
    let (tag, m) = logon(&mut second, "alice", "pw");
    assert_eq!(
        (tag, code(&m)),
        (0x7F, engram_bolt::CONNECTIONS_AT_CAPACITY.to_string()),
        "alice logged off one connection and held a second past her cap of one"
    );
    // Logging on again takes the connection's own place, not a second one.
    let (tag, m) = logon(&mut first, "alice", "pw");
    assert_eq!(tag, 0x70, "alice's own logged-off connection was refused her place: {m:?}");
    // As someone else, the place moves with it: alice's is free again.
    logoff(&mut first);
    assert_eq!(logon(&mut first, "wendy", "pw").0, 0x70);
    let mut third = capped();
    assert_eq!(logon(&mut third, "alice", "pw").0, 0x70, "the place alice gave up for wendy");
    assert_eq!(caps.held_by_realm(Realm(1)), 2);
    // Closed, it gives the place back.
    drop(first);
    assert_eq!(caps.held_by_realm(Realm(1)), 1);
    let mut fourth = capped();
    assert_eq!(logon(&mut fourth, "wendy", "pw").0, 0x70, "a closed connection kept wendy's place");
}

/// D6, owed at the rebase: an embedding provider that cannot answer now is a
/// `TransientError` a driver retries (the application falls back to lexical
/// search), not an `ArgumentError`; one that refused the request stays a
/// client error. And the provider is told who asked — the statement's
/// principal and coordinate — for its audit line.
#[test]
fn an_unavailable_embedding_provider_is_retryable_and_is_told_who_asked() {
    use engram_graph::embed::{EmbedCaller, EmbedError, Embedded, Embedder, current_embed_caller};
    struct Scripted {
        answer: EmbedError,
        callers: Mutex<Vec<Option<Arc<EmbedCaller>>>>,
    }
    impl Embedder for Scripted {
        fn embed(&self, _: &[String], _: Option<&str>) -> Result<Embedded, EmbedError> {
            self.callers.lock().expect("lock").push(current_embed_caller());
            Err(self.answer.clone())
        }
    }
    let rig = Rig::new();
    let down = Arc::new(Scripted {
        answer: EmbedError::Unavailable("its circuit is open".into()),
        callers: Mutex::new(Vec::new()),
    });
    let refusing = Arc::new(Scripted {
        answer: EmbedError::Refused("it does not serve that input".into()),
        callers: Mutex::new(Vec::new()),
    });
    let g = &rig.graphs[&(1, 1)];
    g.set_embedder("down", Some(Arc::clone(&down) as Arc<dyn Embedder>));
    g.set_embedder("refusing", Some(Arc::clone(&refusing) as Arc<dyn Embedder>));
    let mut a = ready(&rig, "alice", &[]);

    let r = run(&mut a, "RETURN ai.text.embed('hello', 'down') AS v");
    assert_eq!(r[0].0, 0x7F, "{r:?}");
    assert_eq!(code(&r[0].1), "Neo.TransientError.General.ProviderUnavailable");
    reset(&mut a);
    let r = run(&mut a, "CALL ai.text.embedBatch(['a', 'b'], 'down') YIELD index RETURN index");
    assert_eq!(code(&r[0].1), "Neo.TransientError.General.ProviderUnavailable", "the batch form too");
    reset(&mut a);
    let r = run(&mut a, "RETURN ai.text.embed('hello', 'refusing') AS v");
    assert_eq!(code(&r[0].1), "Neo.ClientError.Statement.ArgumentError", "a refusal is not retryable");
    reset(&mut a);

    let callers = down.callers.lock().expect("lock").clone();
    assert_eq!(callers.len(), 2);
    for c in &callers {
        let c = c.as_ref().expect("the statement's caller reached the provider");
        assert_eq!(c.principal.as_ref().map(engram_observe::ClientText::as_raw), Some("alice@local"));
        assert_eq!((c.realm, c.namespace), (1, 1));
    }
    assert_eq!(current_embed_caller(), None, "nothing is left installed after the statement");
}

/// The rows of RUN + PULL of `q`, or the FAILURE's `(code, message)`.
fn records(s: &mut BoltServer, q: &str) -> Result<Vec<Vec<Value>>, (String, String)> {
    let mut b = msg(0x10, vec![Pack::Value(s_(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    let bytes = s.feed(&b).expect("run");
    let mut rows = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
        at += 2;
        if size == 0 {
            if let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() {
                let first = fields.into_iter().next().and_then(|f| f.into_value().ok());
                match (tag, first) {
                    (0x71, Some(Value::List(l))) => rows.push(l.to_vec()),
                    (0x7F, Some(Value::Map(m))) => {
                        let text = |k: &str| match m.get(k) {
                            Some(Value::Str(v)) => v.clone(),
                            _ => String::new(),
                        };
                        return Err((text("code"), text("message")));
                    }
                    _ => {}
                }
            }
            payload.clear();
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    Ok(rows)
}

fn last_bookmark(r: &[(u8, BTreeMap<String, Value>)]) -> String {
    match r.last().and_then(|x| x.1.get("bookmark")) {
        Some(Value::Str(b)) => b.clone(),
        other => panic!("no bookmark: {other:?}"),
    }
}

/// A PLANNER HINT IN A TRANSACTION BEGUN AT A POINT IS LOOKED UP IN THE GRAPH
/// AS IT STOOD THERE (L-2124's re-review). A `BEGIN {engram.asOf}`
/// transaction's statements read its point-in-time view, and their hints
/// were looked up in the graph as it stands now: a hint naming an index
/// declared after the point was served, where the same text run at that
/// point by `engram.snapshot.run` is refused. Here `doc_v` stands at the
/// point and `doc_w` is declared after it.
#[test]
fn a_planner_hint_in_a_transaction_begun_at_a_point_is_looked_up_at_its_point() {
    let rig = Rig::new();
    let g = Arc::clone(&rig.graphs[&(1, 1)]);
    let declare = |q: &str| {
        let stmt = engram_cypher::parse_any(q).expect("parse");
        engram_graph::run_stmt(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    };
    declare("CREATE INDEX doc_v FOR (d:Doc) ON (d.v)");
    let mut w = ready(&rig, "wendy", &[]);
    let bm = last_bookmark(&run(&mut w, "CREATE (:Doc {v: 1, w: 1})"));
    declare("CREATE INDEX doc_w FOR (d:Doc) ON (d.w)");
    let begun = replies(&w.feed(&msg(0x11, vec![map(&[("engram.asOf", s_(&bm))])])).expect("begin")).remove(0);
    assert_eq!(begun.0, 0x70, "BEGIN at the bookmark: {begun:?}");
    assert_eq!(
        records(&mut w, "MATCH (d:Doc) USING INDEX d:Doc(v) RETURN d.v AS v"),
        Ok(vec![vec![Value::Int(1)]]),
        "a hint the point's index serves"
    );
    match records(&mut w, "MATCH (d:Doc) USING INDEX d:Doc(w) RETURN d.v AS v") {
        Err((code, message)) => {
            assert_eq!(code, "Neo.ClientError.Schema.IndexNotFound", "{message}");
            assert!(message.contains("USING INDEX d:Doc(w)"), "{message}");
        }
        other => panic!("a hint naming an index declared after the transaction's point was served: {other:?}"),
    }
    reset(&mut w);
    assert_eq!(
        records(&mut w, "MATCH (d:Doc) USING INDEX d:Doc(w) RETURN d.v AS v"),
        Ok(vec![vec![Value::Int(1)]]),
        "the graph as it stands holds the index declared after the point"
    );
}

/// `BEGIN {engram.asOf}` (A6, at the rebase): a transaction that reads the
/// graph as it stood at a bookmark this session was handed — under every
/// check a statement gets, read-only — and that takes nothing else: not a
/// store timestamp, not another realm's bookmark, not the clear form.
#[test]
fn begin_as_of_reads_the_past_under_the_sessions_checks_and_takes_only_its_own_bookmark() {
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    let bm = last_bookmark(&run(&mut w, "CREATE (:Doc {v: 1})"));
    assert!(bm.starts_with("eg3:"));
    run(&mut w, "CREATE (:Doc {v: 2})");
    let meta = |bm: Value| Value::Map([("engram.asOf".to_string(), bm)].into_iter().collect());
    let begin = |s: &mut BoltServer, extra: &[(&str, Value)]| {
        replies(&s.feed(&msg(0x11, vec![map(extra)])).expect("begin")).remove(0)
    };
    let count = "MATCH (d:Doc) RETURN count(d) AS n";

    // In tx_metadata — the map a driver lets an application set — it reads the past.
    assert_eq!(begin(&mut w, &[("tx_metadata", meta(s_(&bm)))]).0, 0x70);
    assert_eq!(records(&mut w, count), Ok(vec![vec![Value::Int(1)]]));
    // Writing through it is refused before anything runs.
    match records(&mut w, "CREATE (:Doc {v: 3})") {
        Err((code, _)) => assert_eq!(code, "Neo.ClientError.Statement.AccessMode"),
        other => panic!("a write through the past was answered: {other:?}"),
    }
    reset(&mut w);
    // COMMIT ends it; the present is as it was.
    assert_eq!(begin(&mut w, &[("engram.asOf", s_(&bm))]).0, 0x70, "the top-level spelling too");
    assert_eq!(records(&mut w, count), Ok(vec![vec![Value::Int(1)]]));
    assert_eq!(replies(&w.feed(&msg(0x12, vec![map(&[])])).expect("commit"))[0].0, 0x70);
    assert_eq!(records(&mut w, count), Ok(vec![vec![Value::Int(2)]]));

    // Never a store timestamp.
    let (tag, m) = begin(&mut w, &[("tx_metadata", meta(Value::Int(1)))]);
    assert_eq!(tag, 0x7F);
    assert_eq!(code(&m), "Neo.ClientError.Transaction.InvalidBookmark");
    reset(&mut w);
    // Never the clear form an unauthenticated session is given.
    let (tag, m) = begin(&mut w, &[("tx_metadata", meta(s_("eg:1")))]);
    assert_eq!((tag, code(&m).as_str()), (0x7F, "Neo.ClientError.Transaction.InvalidBookmark"));
    reset(&mut w);
    // Named twice is refused, not resolved.
    let (tag, m) = begin(&mut w, &[("engram.asOf", s_(&bm)), ("tx_metadata", meta(s_(&bm)))]);
    assert_eq!((tag, code(&m).as_str()), (0x7F, "Neo.ClientError.Request.Invalid"));
    reset(&mut w);
    // A RUN's own asOf is refused by name, never ignored.
    let mut b = msg(0x10, vec![Pack::Value(s_(count)), map(&[]), map(&[("tx_metadata", meta(s_(&bm)))])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    let r = replies(&w.feed(&b).expect("run"));
    assert_eq!((r[0].0, code(&r[0].1).as_str()), (0x7F, "Neo.ClientError.Request.Invalid"));
    reset(&mut w);

    // Another realm's session cannot open it.
    let mut other = ready(&rig, "multi", &[("realm", Value::Int(2))]);
    let (tag, m) = begin(&mut other, &[("tx_metadata", meta(s_(&bm)))]);
    assert_eq!((tag, code(&m).as_str()), (0x7F, "Neo.ClientError.Transaction.InvalidBookmark"));
}

/// Below the retention horizon, a bookmark whose graph has moved on is
/// refused, and the refusal names no number: each is the store's clock.
#[test]
fn begin_as_of_below_the_horizon_is_refused_without_a_number() {
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    let bm = last_bookmark(&run(&mut w, "CREATE (:Doc {v: 1})"));
    for v in 2..20 {
        run(&mut w, &format!("CREATE (:Doc {{v: {v}}})"));
    }
    rig.store.seal();
    rig.store.compact();
    let r = replies(
        &w.feed(&msg(
            0x11,
            vec![map(&[("tx_metadata", Value::Map([("engram.asOf".to_string(), s_(&bm))].into_iter().collect()))])],
        ))
        .expect("begin"),
    );
    assert_eq!(r[0].0, 0x7F);
    assert_eq!(code(&r[0].1), "Neo.ClientError.Transaction.TransactionStartFailed");
    let Some(Value::Str(message)) = r[0].1.get("message") else { panic!("{r:?}") };
    assert!(message.contains("no longer held"), "{message}");
    assert!(!message.chars().any(|c| c.is_ascii_digit()), "no clock in the refusal: {message}");
}

/// The change feed over the wire (A5, at the rebase): its positions are
/// sealed — `eg3c:` — and open only in the realm AND namespace they were
/// issued for; an event's `txId` is a bookmark of its commit, which a
/// point-in-time transaction opens to read the graph as that commit left it.
#[test]
fn a_change_feed_cursor_opens_only_in_its_realm_and_namespace() {
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    let one = |s: &mut BoltServer, q: &str| match records(s, q) {
        Ok(mut rows) => rows.remove(0),
        Err(e) => panic!("{q}: {e:?}"),
    };
    let Value::Str(cur) = one(&mut w, "CALL db.cdc.current() YIELD id RETURN id").remove(0) else { panic!() };
    assert!(cur.starts_with("eg3c:"), "{cur}");
    run(&mut w, "CREATE (:Doc {v: 1})");
    run(&mut w, "CREATE (:Doc {v: 2})");
    let rows = records(&mut w, &format!("CALL db.cdc.query('{cur}') YIELD id, txId RETURN id, txId")).expect("feed");
    assert_eq!(rows.len(), 2);
    let (Value::Str(first_id), Value::Str(first_tx)) = (&rows[0][0], &rows[0][1]) else { panic!("{rows:?}") };
    assert!(first_id.starts_with("eg3c:") && first_tx.starts_with("eg3:"));
    // Resuming from the first event's id gives the second, once.
    assert_eq!(records(&mut w, &format!("CALL db.cdc.query('{first_id}') YIELD id RETURN id")).expect("resume").len(), 1);
    // The first commit's txId is a bookmark: the graph as that commit left it.
    let meta = Value::Map([("engram.asOf".to_string(), Value::Str(first_tx.clone()))].into_iter().collect());
    let r = replies(&w.feed(&msg(0x11, vec![map(&[("tx_metadata", meta)])])).expect("begin"));
    assert_eq!(r[0].0, 0x70, "{r:?}");
    assert_eq!(records(&mut w, "MATCH (d:Doc) RETURN count(d) AS n"), Ok(vec![vec![Value::Int(1)]]));
    reset(&mut w);
    // Another realm: not a position there. Nor a clear one, nor the old log form.
    let mut other = ready(&rig, "multi", &[("realm", Value::Int(2))]);
    for bad in [cur.as_str(), "eg:1.0", "eg:0"] {
        match records(&mut other, &format!("CALL db.cdc.query('{bad}') YIELD id RETURN id")) {
            Err((_, m)) => assert!(m.contains("not issued by this server"), "{bad}: {m}"),
            Ok(r) => panic!("{bad} opened in another realm: {r:?}"),
        }
        reset(&mut other);
    }
}

/// A vector property a procedure set inside a transaction is published at
/// `COMMIT` like a `SET`'s write, so it is held to the same re-check there
/// (remediation plan M1; the rev 275 review): a WRITE grant revoked between
/// the call and the `COMMIT` publishes nothing of it.
#[test]
fn a_vector_property_set_in_a_transaction_is_held_to_its_grant_at_commit() {
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    assert_eq!(run(&mut w, "CREATE (:VecTarget)").last().map(|r| r.0), Some(0x70));
    assert_eq!(send(&mut w, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
    let r = run(&mut w, "MATCH (n:VecTarget) CALL db.create.setNodeVectorProperty(n, 'emb', [1.0, 2.0]) RETURN 1");
    assert_eq!(r.last().map(|r| r.0), Some(0x70), "{r:?}");
    change_policy(&rig, |p| {
        p.revoke(&Grant::new("writer", Effect::Allow, Action::Write, Resource::Realm(Realm(1))).expect("g"));
    });
    let r = send(&mut w, 0x12, vec![]);
    assert_eq!(r[0].0, 0x7F, "the COMMIT was taken: {r:?}");
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden");
    assert!(denied(&rig, "wendy", "WRITE"), "the refused COMMIT is not on the record");
    let g = rig.graphs.get(&(1, 1)).expect("the session's graph");
    let stmt = engram_cypher::parse_any("MATCH (n:VecTarget) WHERE n.emb IS NOT NULL RETURN count(n)").expect("parse");
    let set = engram_graph::run_stmt(g, &stmt, BTreeMap::new()).expect("read").rows;
    assert_eq!(set, vec![vec![Value::Int(0)]], "the vector was published though its grant was revoked");
}

/// A `Doc` written by `w`, a writer of the graph a reader reads.
fn create_doc(w: &mut BoltServer, v: i64) {
    let r = run(w, &format!("CREATE (:Doc {{v: {v}}})"));
    assert_eq!(r.last().map(|r| r.0), Some(0x70), "{r:?}");
}

/// A read's bookmark names its graph's latest commit when the read was
/// answered, carried with its result — never the point the graph has reached
/// by the time its last record is pulled: a commit another session makes in
/// between is not one the read saw.
#[test]
fn a_bookmark_from_a_read_never_names_a_point_later_than_the_read_saw() {
    let rig = Rig::new();
    let g = Arc::clone(&rig.graphs[&(1, 1)]);
    let mut w = ready(&rig, "wendy", &[]);
    create_doc(&mut w, 1);
    create_doc(&mut w, 2);
    let seen = g.commit_point();
    let mut a = ready(&rig, "alice", &[]);
    let mut b = msg(0x10, vec![Pack::Value(s_("MATCH (d:Doc) RETURN d.v AS v ORDER BY v")), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(1))])]));
    let first = a.feed(&b).expect("run");
    assert_eq!(rows(&first), vec![vec![Value::Int(1)]]);
    assert_eq!(
        replies(&first).last().and_then(|r| r.1.get("has_more")),
        Some(&Value::Bool(true)),
        "one record of two is pulled"
    );
    // Another session commits while the read is still being pulled.
    create_doc(&mut w, 3);
    assert!(g.commit_point() > seen, "the commit moved the graph's point");
    let rest = a.feed(&msg(0x3F, vec![map(&[("n", Value::Int(-1))])])).expect("pull");
    assert_eq!(rows(&rest), vec![vec![Value::Int(2)]], "the rest of what the read was answered with");
    let bm = last_bookmark(&replies(&rest));
    assert_eq!(
        rig.security.bookmarks.open(Realm(1), &bm),
        Some(seen),
        "the read's bookmark names a commit made after the read was answered"
    );
}

/// A read answered while a commit it saw is still on its way back to the
/// session that made it — its rows visible, its graph not yet told — names
/// that commit. The store's visibility wait can hold a committing thread
/// there behind an earlier commit, another tenant's included, and a bookmark
/// of the point before it would answer without rows the read returned.
#[test]
fn a_bookmark_from_a_read_names_a_commit_it_saw_before_that_commit_returned() {
    let rig = Rig::new();
    let g = Arc::clone(&rig.graphs[&(1, 1)]);
    let mut w = ready(&rig, "wendy", &[]);
    let a = ready(&rig, "alice", &[]);
    create_doc(&mut w, 1);
    // Its rows, which the store has made visible.
    let docs = "MATCH (d:Doc) RETURN d.v AS v ORDER BY v";
    let read = |s: &mut BoltServer| {
        let mut b = msg(0x10, vec![Pack::Value(s_(docs)), map(&[]), map(&[])]);
        b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
        let bytes = s.feed(&b).expect("run");
        (rows(&bytes), last_bookmark(&replies(&bytes)))
    };
    let (ask, asked) = std::sync::mpsc::channel::<()>();
    let (tell, told) = std::sync::mpsc::channel::<(Vec<Vec<Value>>, String)>();
    let in_window = Arc::new(Mutex::new(None));
    let mut a = std::thread::scope(|scope| {
        // Alice reads on a worker of her own, when the window is open.
        let reader = scope.spawn(move || {
            let mut a = a;
            asked.recv().expect("asked to read");
            tell.send(read(&mut a)).expect("told");
            a
        });
        let (ask, told, seen) = (Mutex::new(ask), Mutex::new(told), Arc::clone(&in_window));
        g.set_commit_window_hook_for_test(Some(Arc::new(move |g: &Graph, ts: u64| {
            let noted = g.commit_point();
            ask.lock().expect("ask").send(()).expect("asked");
            let answered = told.lock().expect("told").recv().expect("the read");
            *seen.lock().expect("seen") = Some((ts, noted, answered));
        })));
        create_doc(&mut w, 2);
        reader.join().expect("the reader")
    });
    let (ts, noted, (answered, bm)) = in_window.lock().expect("seen").take().expect("the commit opened its window");
    assert!(noted < ts, "the graph had already noted the commit, so this proves nothing");
    assert_eq!(
        answered,
        vec![vec![Value::Int(1)], vec![Value::Int(2)]],
        "the read in the window did not see the commit's row"
    );
    let point = rig.security.bookmarks.open(Realm(1), &bm).expect("the bookmark opens");
    assert_eq!(point, ts, "the read's bookmark names the point before a commit whose rows it returned");
    assert_eq!(send(&mut a, 0x11, vec![map(&[("engram.asOf", s_(&bm))])])[0].0, 0x70, "BEGIN at the bookmark");
    assert_eq!(records(&mut a, docs), Ok(answered), "the graph at the read's bookmark answers what the read did");
}

/// What a read's bookmark promises, read back: `BEGIN {engram.asOf}` at it
/// answers what the read answered, though another session committed after the
/// read was answered and before its bookmark was handed over — for a read
/// pulled after the commit, a read transaction committed after it, and a
/// result an in-process session takes whole. A point-in-time transaction,
/// which reads the past, hands back none.
#[test]
fn a_bookmark_from_a_read_never_names_a_point_later_than_what_that_read_saw() {
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    let mut a = ready(&rig, "alice", &[]);
    let count = "MATCH (d:Doc) RETURN count(d) AS n";
    let n = |k: i64| Ok(vec![vec![Value::Int(k)]]);
    let read_at = |s: &mut BoltServer, bm: &str| {
        assert_eq!(send(s, 0x11, vec![map(&[("engram.asOf", s_(bm))])])[0].0, 0x70, "BEGIN at the bookmark");
        let read = records(s, count);
        assert_eq!(send(s, 0x13, vec![])[0].0, 0x70, "ROLLBACK");
        read
    };
    create_doc(&mut w, 1);

    // An autocommit read, answered before the other session's commit and
    // pulled after it.
    assert_eq!(send(&mut a, 0x10, vec![Pack::Value(s_(count)), map(&[]), map(&[])])[0].0, 0x70, "RUN");
    create_doc(&mut w, 2);
    let pulled = a.feed(&msg(0x3F, vec![map(&[("n", Value::Int(-1))])])).expect("pull");
    assert_eq!(rows(&pulled), vec![vec![Value::Int(1)]]);
    let read = last_bookmark(&replies(&pulled));
    assert_eq!(read_at(&mut a, &read), n(1), "a read pulled after another session's commit");

    // A read transaction, its statement answered before the other session's
    // commit and the transaction committed after it.
    assert_eq!(send(&mut a, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
    assert_eq!(records(&mut a, count), n(2));
    create_doc(&mut w, 3);
    let committed = send(&mut a, 0x12, vec![]);
    assert_eq!(committed[0].0, 0x70, "COMMIT: {committed:?}");
    assert_eq!(read_at(&mut a, &last_bookmark(&committed)), n(2), "a read transaction committed after it");

    // A point-in-time transaction reads the past and moves nothing: neither
    // its statement's stream nor its COMMIT hands back a bookmark, so the
    // one its session holds is not taken back to the point it read.
    assert_eq!(send(&mut a, 0x11, vec![map(&[("engram.asOf", s_(&read))])])[0].0, 0x70, "BEGIN at the read");
    let mut b = msg(0x10, vec![Pack::Value(s_(count)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    let pulled = a.feed(&b).expect("run");
    assert_eq!(rows(&pulled), vec![vec![Value::Int(1)]]);
    let ended = replies(&pulled);
    assert_eq!(
        ended.last().map(|r| r.1.get("bookmark")),
        Some(None),
        "a stream in a point-in-time transaction named a point: {ended:?}"
    );
    create_doc(&mut w, 4);
    let committed = send(&mut a, 0x12, vec![]);
    assert_eq!(committed[0].0, 0x70, "COMMIT: {committed:?}");
    assert_eq!(committed[0].1.get("bookmark"), None, "a point-in-time transaction's COMMIT named a point");
    // Nor a result an in-process session takes whole there.
    assert_eq!(send(&mut a, 0x11, vec![map(&[("engram.asOf", s_(&read))])])[0].0, 0x70, "BEGIN at the read");
    assert_eq!(send(&mut a, 0x10, vec![Pack::Value(s_(count)), map(&[]), map(&[])])[0].0, 0x70, "RUN");
    let taken = a.take_result(None).expect("the result");
    assert_eq!(
        (taken.rows, taken.bookmark),
        (vec![vec![Value::Int(1)]], None),
        "a result taken in a point-in-time transaction"
    );
    assert_eq!(send(&mut a, 0x13, vec![])[0].0, 0x70, "ROLLBACK");

    // In process: answered, the other session commits, the result is taken.
    assert_eq!(send(&mut a, 0x10, vec![Pack::Value(s_(count)), map(&[]), map(&[])])[0].0, 0x70, "RUN");
    create_doc(&mut w, 5);
    let taken = a.take_result(None).expect("the result");
    assert_eq!(taken.rows, vec![vec![Value::Int(4)]]);
    let bm = taken.bookmark.expect("a bookmark");
    assert_eq!(read_at(&mut a, &bm), n(4), "a result taken whole in process");
}

/// A refused LOGON's record named neither the address it came from nor the
/// principal its credential claimed (remediation plan M31). Every refusal
/// before authentication hands both to the trail now, for the trail to
/// pseudonymise: a wrong password, a throttled attempt, a token that does
/// not hold, a bootstrap token off loopback, and a LOGON nothing was free to
/// verify — and an oversized credential, which is never read, its source
/// alone. An IPv4 peer of a dual-stack listener is named as its IPv4
/// address.
#[test]
fn a_refused_logon_names_its_source_and_claimed_principal_to_the_trail() {
    let rig = Rig::new();
    let from = |peer: &str| {
        let mut s = rig.session();
        s.set_peer_addr(peer.into());
        hello(&mut s, &[]);
        s
    };
    // Three wrong passwords, past the free allowance, and a throttled fourth.
    for _ in 0..4 {
        assert_eq!(logon(&mut from("10.0.0.11"), "alice", "wrong").0, 0x7F);
    }
    let token = msg(0x6A, vec![map(&[("scheme", s_("bearer")), ("credentials", s_("bob:1"))])]);
    assert_eq!(replies(&from("::ffff:10.0.0.12").feed(&token).expect("logon"))[0].0, 0x7F, "an expired token");
    let long = "a".repeat(2 * engram_bolt::MAX_CREDENTIAL_BYTES);
    assert_eq!(logon(&mut from("10.0.0.13"), &long, "pw").0, 0x7F, "an oversized credential");
    assert_eq!(logon(&mut from("10.0.0.15"), "bootstrap", "token").0, 0x7F, "a bootstrap token off loopback");
    let mut s = from("10.0.0.14");
    s.set_deferred_logon(true);
    let carol = msg(0x6A, vec![map(&[("scheme", s_("basic")), ("principal", s_("carol")), ("credentials", s_("pw"))])]);
    assert!(s.feed(&carol).expect("logon").is_empty(), "answered before its verdict");
    let pending = s.take_pending_logon().expect("handed over");
    s.deliver_logon(pending.unattempted());
    drop(pending);
    assert_eq!(replies(&s.feed(&[]).expect("the verdict"))[0].0, 0x7F, "a LOGON nothing verified");

    type Named = Option<(String, String)>;
    let named = |p: Option<&Party>| -> Named { p.and_then(Party::named).map(|(i, s)| (i.to_string(), s.to_string())) };
    let refusals: Vec<(String, Named, Named)> = rig
        .audit
        .0
        .lock()
        .expect("lock")
        .iter()
        .filter_map(|(_, _, e)| match e {
            AuditEvent::AuthFailed { reason, .. } => Some((reason.clone(), named(e.source()), named(e.claimed()))),
            AuditEvent::LoginThrottled { .. } => Some(("throttled".into(), named(e.source()), named(e.claimed()))),
            _ => None,
        })
        .collect();
    let source = |a: &str| Some((SOURCE_ISSUER.to_string(), a.to_string()));
    let claimed = |i: &str, s: &str| Some((i.to_string(), s.to_string()));
    let wrong = ("the credentials did not verify".to_string(), source("10.0.0.11"), claimed("local", "alice"));
    let want = vec![
        wrong.clone(),
        wrong.clone(),
        wrong,
        ("throttled".into(), source("10.0.0.11"), claimed("local", "alice")),
        ("policy refused".into(), source("10.0.0.12"), claimed("https://idp.test", "bob")),
        ("the credential exceeds the size limit".into(), source("10.0.0.13"), None),
        ("the bootstrap token was presented off loopback".into(), source("10.0.0.15"), claimed("local", "bootstrap")),
        ("no thread was free to verify the credential".into(), source("10.0.0.14"), claimed("local", "carol")),
    ];
    assert_eq!(refusals, want, "a refusal's source or claimed principal is not what the session was sent");
}

/// A read-only explicit transaction reads one snapshot: the instant it
/// began (L-1088). transactions.md promises it "sees exactly the versions
/// committed at or before" its snapshot, and the engine's reads inside it read
/// the newest committed versions, row by row: a commit another session made
/// between its statements was seen by the next one. Its `COMMIT`'s bookmark
/// names what it read, and a point-in-time transaction there answers it
/// again; once it ends, the session's next statement sees the commit.
#[test]
fn a_read_only_explicit_transaction_does_not_see_a_commit_that_lands_between_its_statements() {
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    let mut a = ready(&rig, "alice", &[]);
    create_doc(&mut w, 1);
    let docs = "MATCH (d:Doc) RETURN d.v AS v ORDER BY v";
    let one = Ok(vec![vec![Value::Int(1)]]);
    assert_eq!(send(&mut a, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
    assert_eq!(records(&mut a, docs), one, "the first statement");
    create_doc(&mut w, 2);
    assert_eq!(records(&mut a, docs), one, "a statement after another session's commit saw it");
    assert_eq!(
        records(&mut a, "MATCH (d:Doc) RETURN count(d) AS n"),
        Ok(vec![vec![Value::Int(1)]]),
        "a count after another session's commit saw it"
    );
    let committed = send(&mut a, 0x12, vec![]);
    assert_eq!(committed[0].0, 0x70, "COMMIT: {committed:?}");
    let bm = last_bookmark(&committed);
    assert_eq!(send(&mut a, 0x11, vec![map(&[("engram.asOf", s_(&bm))])])[0].0, 0x70, "BEGIN at the bookmark");
    assert_eq!(records(&mut a, docs), one, "the graph at the transaction's bookmark answers what it read");
    assert_eq!(send(&mut a, 0x13, vec![])[0].0, 0x70, "ROLLBACK");
    assert_eq!(
        records(&mut a, docs),
        Ok(vec![vec![Value::Int(1)], vec![Value::Int(2)]]),
        "the session's next statement after the transaction"
    );
    // A transaction that writes is validated at its COMMIT, as before: one
    // whose read moved under it is refused, and publishes nothing. Wendy's
    // second session reads, her first writes what it read, and the second
    // writes it too.
    let mut w2 = ready(&rig, "wendy", &[]);
    assert_eq!(send(&mut w2, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
    assert_eq!(records(&mut w2, "MATCH (d:Doc {v: 1}) RETURN d.v AS v"), one);
    let first = run(&mut w, "MATCH (d:Doc {v: 1}) SET d.seen = 'first'");
    assert_eq!(first.last().map(|r| r.0), Some(0x70), "{first:?}");
    let wrote = run(&mut w2, "MATCH (d:Doc {v: 1}) SET d.seen = 'second'");
    assert_eq!(wrote.last().map(|r| r.0), Some(0x70), "{wrote:?}");
    let refused = send(&mut w2, 0x12, vec![]);
    assert_eq!(refused[0].0, 0x7F, "a writing transaction whose read moved under it committed: {refused:?}");
    reset(&mut w2);
    assert_eq!(
        records(&mut a, "MATCH (d:Doc {v: 1}) RETURN d.seen AS s"),
        Ok(vec![vec![s_("first")]]),
        "the refused commit published nothing"
    );
}

/// And within one statement: a commit that lands while a statement of a
/// read-only explicit transaction runs is not in what the statement answers.
/// The commit lands where the statement builds a property column, between
/// its two reads of the documents (the index-build hook, on the statement's
/// thread); read row by row, the second read counted the commit's document
/// and the first did not.
#[test]
fn a_read_only_explicit_transaction_does_not_see_a_commit_that_lands_within_one_statement() {
    let rig = Rig::new();
    let w = Arc::new(Mutex::new(ready(&rig, "wendy", &[])));
    let mut a = ready(&rig, "alice", &[]);
    for v in 1..=40 {
        create_doc(&mut w.lock().expect("wendy"), v);
    }
    assert_eq!(send(&mut a, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
    assert_eq!(records(&mut a, "MATCH (d:Doc) RETURN count(d) AS n"), Ok(vec![vec![Value::Int(40)]]));
    let landed = Arc::new(AtomicBool::new(false));
    {
        let (w, landed) = (Arc::clone(&w), Arc::clone(&landed));
        engram_graph::set_index_build_race_hook_for_test(Some(Box::new(move |_: &Graph| {
            std::thread::scope(|s| {
                s.spawn(|| create_doc(&mut w.lock().expect("wendy"), 41)).join().expect("wendy's commit");
            });
            landed.store(true, Ordering::SeqCst);
        })));
    }
    let both = records(
        &mut a,
        "MATCH (d:Doc) WHERE d.v > 0 WITH count(d) AS before, sum(d.v) AS total \
         MATCH (e:Doc) RETURN before, total, count(e) AS after",
    );
    engram_graph::set_index_build_race_hook_for_test(None);
    assert!(landed.load(Ordering::SeqCst), "the commit did not land within the statement, so this proves nothing");
    assert_eq!(
        both,
        Ok(vec![vec![Value::Int(40), Value::Int(820), Value::Int(40)]]),
        "a statement of a read-only transaction saw a commit that landed while it ran"
    );
    assert_eq!(send(&mut a, 0x13, vec![])[0].0, 0x70, "ROLLBACK");
    assert_eq!(records(&mut a, "MATCH (d:Doc) RETURN count(d) AS n"), Ok(vec![vec![Value::Int(41)]]));
}

// ─── EXPLAIN and PROFILE (ledger L-2195) ────────────────────────────────────

/// A plan map's field.
fn field<'a>(plan: &'a Value, key: &str) -> &'a Value {
    match plan {
        Value::Map(m) => m.get(key).unwrap_or_else(|| panic!("no `{key}` in {m:?}")),
        other => panic!("a plan is a map, not {other:?}"),
    }
}

fn operator(plan: &Value) -> String {
    match field(plan, "operatorType") {
        Value::Str(s) => s.clone(),
        other => panic!("operatorType {other:?}"),
    }
}

fn plan_arg<'a>(plan: &'a Value, key: &str) -> Option<&'a Value> {
    match field(plan, "args") {
        Value::Map(m) => m.get(key),
        other => panic!("args {other:?}"),
    }
}

/// The operator at the bottom of a plan's first children: its anchor.
fn anchor_of(plan: &Value) -> &Value {
    match field(plan, "children") {
        Value::List(c) if !c.is_empty() => anchor_of(&c[0]),
        _ => plan,
    }
}

fn fields_of(m: &BTreeMap<String, Value>) -> Vec<Value> {
    match m.get("fields") {
        Some(Value::List(f)) => f.to_vec(),
        other => panic!("no fields: {other:?}"),
    }
}

/// `EXPLAIN q` answers q's fields, no record, and a last SUCCESS carrying
/// q's `type` and `plan`, and runs nothing; `PROFILE q` answers q's rows and
/// a `profile` whose root counts them.
#[test]
fn explain_answers_its_plan_and_runs_nothing_and_profile_runs_and_counts() {
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    let r = run(&mut w, "EXPLAIN CREATE (:Explained {x: 1})");
    assert_eq!(r.iter().map(|m| m.0).collect::<Vec<_>>(), [0x70, 0x70], "{r:?}");
    assert!(fields_of(&r[0].1).is_empty());
    assert_eq!(r[1].1.get("type"), Some(&s("w")));
    let plan = r[1].1.get("plan").expect("EXPLAIN's summary carries its plan");
    assert_eq!(operator(plan), "ProduceResults");
    assert_eq!(plan_arg(plan, "planner"), Some(&s("ENGRAM")));
    assert_eq!(count(&rig, "Explained"), 0, "EXPLAIN ran its write");

    assert_eq!(run(&mut w, "CREATE (:Person {name: 'ann'})").last().map(|m| m.0), Some(0x70));
    let r = run(&mut w, "explain MATCH (p:Person) RETURN p.name AS name");
    assert_eq!(r.iter().map(|m| m.0).collect::<Vec<_>>(), [0x70, 0x70], "EXPLAIN sent a record: {r:?}");
    assert_eq!(fields_of(&r[0].1), [s("name")]);
    assert_eq!(r[1].1.get("type"), Some(&s("r")));
    let anchor = anchor_of(r[1].1.get("plan").expect("a plan"));
    assert_eq!(operator(anchor), "NodeByLabelScan");
    assert_eq!(plan_arg(anchor, "EstimatedRows"), Some(&Value::Float(1.0)));

    let r = run(&mut w, "PROFILE MATCH (p:Person) RETURN p.name AS name");
    assert_eq!(r.iter().map(|m| m.0).collect::<Vec<_>>(), [0x70, 0x71, 0x70], "{r:?}");
    let profile = r[2].1.get("profile").expect("PROFILE's summary carries its profile");
    assert_eq!(field(profile, "rows"), &Value::Int(1));
    for key in ["dbHits", "time", "pageCacheHits", "pageCacheMisses", "pageCacheHitRatio"] {
        let _ = field(profile, key);
        let _ = field(anchor_of(profile), key);
    }
    assert!(!r[2].1.contains_key("plan"));
    // A statement that does not parse is refused as itself.
    let r = run(&mut w, "EXPLAIN MATCH (n RETURN n");
    assert_eq!(code(&r[0].1), "Neo.ClientError.Statement.SyntaxError");
    reset(&mut w);
    // Administration has no plan.
    let r = run(&mut w, "EXPLAIN CREATE ROLE payroll IF NOT EXISTS FOR REALM 1");
    assert_eq!(code(&r[0].1), "Neo.ClientError.Statement.NotSupported");
    reset(&mut w);
}

/// EXPLAIN is authorized exactly as its statement (the security session's
/// review, point 2): a write the session may not make is refused, and on the
/// record, as the write would be. In read access mode EXPLAIN of a write is
/// described, as nothing runs; PROFILE of it is refused as the write is.
#[test]
fn explain_is_authorized_as_its_statement() {
    let rig = Rig::new();
    let mut a = ready(&rig, "alice", &[]);
    let r = run(&mut a, "EXPLAIN CREATE (:NotAlices)");
    assert_eq!(r[0].0, 0x7F, "a reader had a write described: {r:?}");
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden");
    assert!(denied(&rig, "alice", "WRITE"), "the refused EXPLAIN is not on the record");
    reset(&mut a);

    let mut w = ready(&rig, "wendy", &[]);
    let r = run_with(&mut w, "EXPLAIN CREATE (:InReadMode)", &[("mode", s_("r"))]);
    assert_eq!(r.last().map(|m| m.0), Some(0x70), "{r:?}");
    assert!(r.last().is_some_and(|m| m.1.contains_key("plan")));
    let r = run_with(&mut w, "PROFILE CREATE (:InReadMode)", &[("mode", s_("r"))]);
    assert_eq!(code(&r[0].1), "Neo.ClientError.Statement.AccessMode");
    reset(&mut w);
    assert_eq!(count(&rig, "InReadMode"), 0);
}

/// An EXPLAIN in an explicit transaction writes nothing, so its COMMIT has
/// nothing to decide again: a DENY WRITE on the whole graph made before the
/// COMMIT leaves it alone, as it would a transaction that only read.
#[test]
fn an_explain_in_a_transaction_keeps_no_write_for_its_commit() {
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    assert_eq!(send(&mut w, 0x11, vec![map(&[])])[0].0, 0x70, "BEGIN");
    assert_eq!(run(&mut w, "EXPLAIN CREATE (:Planned)").last().map(|m| m.0), Some(0x70));
    change_policy(&rig, |p| {
        let graph = Resource::Namespace(Realm(1), Namespace(1));
        p.grant(Grant::new("writer", Effect::Deny, Action::Write, graph).expect("g")).expect("grant");
    });
    let r = send(&mut w, 0x12, vec![]);
    assert_eq!(r[0].0, 0x70, "the COMMIT of a transaction that only described a write was refused: {:?}", r[0].1);
    assert_eq!(count(&rig, "Planned"), 0);
    assert!(!denied(&rig, "wendy", "WRITE"));
}

/// A plan tells no count under a scope that hides a label (the security
/// session's review, point 2): a label's count holds the nodes another label
/// hides. And PROFILE there says rows and time alone: a scan's store reads
/// count the hidden nodes too.
#[test]
fn a_plan_tells_nothing_a_scope_hides() {
    let rig = Rig::new();
    let mut w = ready(&rig, "wendy", &[]);
    let r = run(&mut w, "CREATE (:Person {name: 'a'}), (:Person:Secret {name: 's'})");
    assert_eq!(r.last().map(|m| m.0), Some(0x70));
    let estimate = |rig: &Rig| {
        let mut a = ready(rig, "alice", &[]);
        let r = run(&mut a, "EXPLAIN MATCH (p:Person) RETURN p.name");
        plan_arg(anchor_of(r[1].1.get("plan").expect("a plan")), "EstimatedRows").cloned()
    };
    assert_eq!(estimate(&rig), Some(Value::Float(2.0)));
    change_policy(&rig, |p| {
        let secret = Resource::Label {
            realm: Realm(1),
            ns: Namespace(1),
            label: "Secret".into(),
        };
        p.grant(Grant::new("reader", Effect::Deny, Action::Read, secret).expect("g")).expect("grant");
    });
    assert_eq!(estimate(&rig), None, "a count over a label told the nodes another label hides");
    let mut a = ready(&rig, "alice", &[]);
    let r = run(&mut a, "PROFILE MATCH (p:Person) RETURN p.name");
    let profile = r.last().and_then(|m| m.1.get("profile")).expect("a profile");
    assert_eq!(field(profile, "rows"), &Value::Int(1), "the hidden person was returned");
    assert_eq!(field(profile, "dbHits"), &Value::Int(0));
    assert!(plan_arg(profile, "Ran").is_none());
    assert!(plan_arg(anchor_of(profile), "Won").is_none());
}

// ─── A message is assembled once (ledger L-2399) ─────────────────────────────

/// The server's reader reads 16 KiB at a time.
const READ: usize = 16 * 1024;

/// The chunks of the first message in `bytes`.
fn chunks_of(bytes: &[u8]) -> u64 {
    let (mut at, mut n) = (0usize, 0u64);
    loop {
        let size = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
        at += 2 + size;
        if size == 0 {
            return n;
        }
        n += 1;
    }
}

/// A RUN of `RETURN size($big) AS n` whose payload is `len` bytes.
fn run_of_payload(len: usize) -> Vec<u8> {
    let fields = |big: &str| vec![Pack::Value(s_("RETURN size($big) AS n")), map(&[("big", s_(big))]), map(&[])];
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(0x10, &fields(&"x".repeat(1 << 20)), &mut payload).expect("encode");
    let big = "x".repeat((1 << 20) + len - payload.len());
    let out = chunked(0x10, fields(&big));
    payload.clear();
    engram_bolt::packstream::encode_struct(0x10, &fields(&big), &mut payload).expect("encode");
    assert_eq!(payload.len(), len, "the RUN's payload");
    out
}

/// A message is copied into itself once, however its bytes arrive. Fed a
/// read at a time, as the server's reader feeds it, a RUN was rebuilt from
/// its first chunk at every read and dropped while incomplete: a message of S
/// bytes copied about S²/32 KiB bytes, 2 GiB for this one of 8 MiB. Each of
/// its chunks is copied once now, and it answers as it did.
#[test]
fn a_message_fed_a_read_at_a_time_is_copied_once() {
    let rig = Rig::new();
    let mut s = ready(&rig, "alice", &[]);
    let big = "x".repeat(8 << 20);
    let run = chunked(0x10, vec![Pack::Value(s_("RETURN size($big) AS n")), map(&[("big", s_(&big))]), map(&[])]);
    let (out, trace) = engram_observe::with_trace(|| {
        let mut out = Vec::new();
        for piece in run.chunks(READ) {
            out.extend(s.feed(piece).expect("a read of the RUN"));
        }
        out
    });
    let copied = trace.counters().get("bolt.a message's chunk was copied into it").copied().unwrap_or(0);
    assert_eq!(copied, chunks_of(&run), "the RUN's {} chunks were copied {copied} times", chunks_of(&run));
    assert_eq!(replies(&out).first().map(|r| r.0), Some(0x70), "{:?}", replies(&out));
    let (rows, last) = pull(&mut s, -1);
    assert_eq!(last.0, 0x70, "{last:?}");
    assert_eq!(rows, vec![vec![Value::Int(8 << 20)]]);
}

/// Before LOGON a message is held to 64 KiB however it arrives (remediation
/// plan M6): one byte past it, fed a byte at a time, is refused as the header
/// of the chunk that carries the byte past it arrives, before that chunk is
/// read, and every byte before it was taken. It holds the bound and the cap's
/// count of a message's bytes, not the single copy: the server before counted
/// the first chunk's header with them and refused two bytes sooner, at that
/// chunk's last byte.
#[test]
fn one_byte_past_the_cap_before_logon_fed_a_byte_at_a_time_is_refused() {
    let rig = Rig::new();
    let mut s = rig.session();
    assert_eq!(hello(&mut s, &[]).0, 0x70);
    let payload = vec![0xB1u8; engram_bolt::PREAUTH_MAX_MESSAGE_BYTES + 1];
    let mut bytes = Vec::new();
    for c in payload.chunks(0xFFFF) {
        bytes.extend_from_slice(&(c.len() as u16).to_be_bytes());
        bytes.extend_from_slice(c);
    }
    bytes.extend_from_slice(&[0, 0]);
    let at = bytes
        .iter()
        .position(|b| s.feed(std::slice::from_ref(b)).is_err())
        .expect("one byte past the cap before LOGON was refused");
    // The second chunk's header ends at 2 + 65535 + 2.
    assert_eq!(at, 2 + 0xFFFF + 1, "refused at byte {at}");
}

/// A message never terminated is refused once its next chunk would carry it
/// past the session's cap, whatever the reads it arrives in. It holds the
/// bound, not the single copy: without the copy it passes too, by design.
#[test]
fn a_message_never_terminated_is_refused_at_the_cap() {
    let rig = Rig::new();
    let mut s = ready(&rig, "alice", &[]);
    s.set_max_message_bytes(1 << 20);
    let mut chunk = 0xFFFFu16.to_be_bytes().to_vec();
    chunk.extend(vec![0xB1u8; 0xFFFF]);
    let stream: Vec<u8> = chunk.iter().copied().cycle().take(chunk.len() * 20).collect();
    let mut fed = 0usize;
    let refused = stream
        .chunks(READ)
        .find_map(|piece| match s.feed(piece) {
            Ok(_) => {
                fed += piece.len();
                None
            }
            Err(e) => Some(e),
        })
        .expect("a message never terminated was refused");
    assert!(format!("{refused:?}").contains("larger than"), "{refused:?}");
    // Sixteen chunks fit (16 × 65535 = 1,048,560 bytes of 1,048,576); the
    // seventeenth's header is refused in the read that carries it.
    assert!(fed < 17 * chunk.len(), "{fed} bytes taken of a message past its cap");
    assert!(fed >= 16 * chunk.len() - READ, "refused early, at {fed} bytes");
}

/// A message exactly at the session's cap is taken, and one a byte longer is
/// refused: the cap counts the message's bytes, never the chunk headers
/// between them.
#[test]
fn a_message_exactly_at_the_cap_is_taken_and_one_byte_more_is_not() {
    let rig = Rig::new();
    let cap = (1 << 20) + 12_345;
    for (len, taken) in [(cap, true), (cap + 1, false)] {
        let mut s = ready(&rig, "alice", &[]);
        s.set_max_message_bytes(cap);
        let run = run_of_payload(len);
        let fed: Result<Vec<u8>, _> = run.chunks(READ).try_fold(Vec::new(), |mut out, piece| {
            out.extend(s.feed(piece)?);
            Ok::<_, engram_bolt::WireError>(out)
        });
        match fed {
            Ok(out) => {
                assert!(taken, "a RUN of {len} bytes was taken past a cap of {cap}");
                assert_eq!(replies(&out).first().map(|r| r.0), Some(0x70), "{:?}", replies(&out));
            }
            Err(e) => assert!(!taken, "a RUN of {len} bytes, at a cap of {cap}, was refused: {e:?}"),
        }
    }
}
