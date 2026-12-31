//! An administrative statement's session rules (security milestone §4.1,
//! §4.3, §4.6), sans-io: what the SESSION decides before the server's
//! executor sees a statement — authenticated, outside an explicit
//! transaction, over TLS (or plaintext from loopback, in the development
//! profile alone), stepped up unless it is the bootstrap session — and that
//! every refusal is on the record. The executor here is a
//! stand-in that reports what it was given; the real one is the server's.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use engram_audit::AuditEvent;
use engram_authz::{
    AuthError, AuthMethod, Authenticator, BOOTSTRAP_PRINCIPAL, BootstrapAuthenticator,
    ChainAuthenticator, Credentials, LoginThrottle, PolicySnapshot, Principal, PrincipalParts,
    ThrottleConfig,
};
use engram_bolt::{
    AdminContext, AdminExecutor, AdminRefusal, AuditRefused, AuditSink, AuditTicket, BookmarkKey,
    BoltServer, Decoder, GraphResolver, Pack, ResolveError, SessionSecurity, StatementRegistry,
};
use engram_crypto::{Dek, KeyEpoch, KeyId, SystemKeyRng};
use engram_cypher::{AdminCmd, Value};
use engram_graph::{Graph, QueryResult};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Bearer tokens for tests: `subject|realm,realm|role,role|strong`.
struct Tokens;

impl Authenticator for Tokens {
    fn accepts(&self, c: &Credentials<'_>) -> bool {
        matches!(c, Credentials::Bearer { .. })
    }
    fn authenticate(&self, c: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
        let Credentials::Bearer { token } = *c else {
            return Err(AuthError::Malformed);
        };
        let parts: Vec<&str> = token.split('|').collect();
        let [subject, realms, roles, strong] = parts[..] else {
            return Err(AuthError::Malformed);
        };
        Ok(Principal::new(PrincipalParts {
            subject: subject.into(),
            issuer: "https://idp.test".into(),
            realms: realms
                .split(',')
                .filter(|r| !r.is_empty())
                .map(|r| Realm(r.parse().expect("realm")))
                .collect(),
            roles: roles.split(',').filter(|r| !r.is_empty()).map(str::to_string).collect(),
            authenticated_at_ms: now_ms,
            expires_at_ms: Some(now_ms + 600_000),
            method: Some(AuthMethod::Oidc),
            strong: strong == "strong",
            ..PrincipalParts::default()
        }))
    }
}

/// Every record taken, and the ones asked for durable — waited on before
/// the caller went on.
#[derive(Default)]
struct Recorded(Mutex<Vec<(Option<String>, AuditEvent)>>, Mutex<Vec<AuditEvent>>);

impl AuditSink for Recorded {
    fn record(&self, _: u64, _: Realm, actor: Option<&Principal>, e: AuditEvent) -> Result<Option<AuditTicket>, AuditRefused> {
        self.0
            .lock()
            .expect("lock")
            .push((actor.map(|p| p.subject().to_string()), e));
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = tx.send(Ok(1));
        Ok(Some(rx))
    }

    fn record_durable(&self, c: u64, realm: Realm, actor: Option<&Principal>, e: AuditEvent) -> Result<(), AuditRefused> {
        self.1.lock().expect("lock").push(e.clone());
        self.record(c, realm, actor, e).map(|_| ())
    }
}

/// What a custodian answers, in [`Echo`]'s refusal of `DROP ROLE custodian`.
const CUSTODIAN_SAID: &str = "OpenBao denied the request: POST transit/keys/engram-realm-7: 403 permission denied";

/// Reports who asked and over what, records a DDL event first, refuses
/// `DROP ROLE refuse`, and refuses `DROP ROLE custodian` as a key realm 7's
/// custodian would not produce.
#[derive(Default)]
struct Echo(AtomicU64);

impl AdminExecutor for Echo {
    fn execute(&self, cx: &mut AdminContext<'_>, cmd: &AdminCmd) -> Result<QueryResult, AdminRefusal> {
        self.0.fetch_add(1, Ordering::Relaxed);
        if let AdminCmd::DropRole { name, .. } = cmd {
            if name == "refuse" {
                return Err(AdminRefusal::invalid("role \"refuse\" does not exist"));
            }
            if name == "custodian" {
                return Err(AdminRefusal::keys_unavailable("the column key", Realm(7), CUSTODIAN_SAID));
            }
            if name == "nested" || name == "nested_answered" {
                // A read refused under a view of the executor's own, nested
                // in the statement's: realm 7's row, read under a view of
                // another of its namespaces.
                let view = engram_store::KeyView::statement((Realm(7), Namespace(2)), &[]);
                let _ = engram_store::with_key_view(Arc::clone(&view), || booted_store().get(&row_of_realm_7(), b"a"));
                if name == "nested" {
                    // Answered as the executor's helpers answer a key
                    // unavailable mid-run.
                    return Err(AdminRefusal::keys_unavailable("the column key", Realm(7), CUSTODIAN_SAID));
                }
                // Answered as a value not known; and whether the statement's
                // own view, which the executor's next helper looks at
                // before it starts, refused anything.
                let next = engram_store::current_key_view().is_some_and(|v| v.refusal().is_none());
                return Ok(QueryResult {
                    columns: vec!["refused".into(), "count".into(), "next".into()],
                    rows: vec![vec![Value::Bool(view.is_refused()), Value::Null, Value::Bool(next)]],
                });
            }
            if name == "unviewed" {
                // A store access its executor wrapped in no view of its own,
                // after the store's boot completed.
                let _ = booted_store().get(&row_of_realm_7(), b"a");
                return Ok(QueryResult {
                    columns: vec!["read".into()],
                    rows: vec![vec![Value::Bool(true)]],
                });
            }
        }
        cx.record(AuditEvent::Ddl {
            command: "ECHO".into(),
            statement: engram_audit::StatementDigest(cx.caller.statement),
            target: None,
        })
        .map_err(|_| AdminRefusal::audit_unavailable())?;
        Ok(QueryResult {
            columns: vec!["subject".into(), "tls".into(), "loopback".into()],
            rows: vec![vec![
                Value::Str(cx.caller.principal.subject().into()),
                Value::Bool(cx.caller.tls),
                Value::Bool(cx.caller.loopback),
            ]],
        })
    }
}

/// A store whose server's boot has completed: from there on it refuses an
/// access made with no key view.
fn booted_store() -> &'static Store {
    static BOOTED: std::sync::OnceLock<Store> = std::sync::OnceLock::new();
    BOOTED.get_or_init(|| {
        let store = Store::new();
        store.require_key_views();
        store
    })
}

/// Where realm 7's rows of [`booted_store`] are.
fn row_of_realm_7() -> engram_key::KeyPrefix {
    engram_key::KeyPrefix {
        realm: Realm(7),
        namespace: Namespace(1),
        kind: engram_key::Kind::NODE,
        partition: engram_key::Partition(1),
    }
}

struct Rig {
    audit: Arc<Recorded>,
    echo: Arc<Echo>,
    bootstrap: Arc<BootstrapAuthenticator>,
    token: String,
    security: Arc<SessionSecurity>,
    graph: Arc<Graph>,
}

impl Rig {
    fn new(step_up: bool) -> Rig {
        let (bootstrap, token) =
            BootstrapAuthenticator::arm(&SystemKeyRng::new(), 1_000_000, 600_000).expect("arm");
        let bootstrap = Arc::new(bootstrap);
        let audit = Arc::new(Recorded::default());
        let echo = Arc::new(Echo::default());
        let dek = Dek::generate(
            KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)),
            &SystemKeyRng::new(),
        )
        .expect("key");
        let snapshot = Arc::new(PolicySnapshot::new());
        let security = Arc::new(SessionSecurity {
            authenticator: Arc::new(
                ChainAuthenticator::new()
                    .with(Arc::clone(&bootstrap) as Arc<dyn Authenticator>)
                    .with(Arc::new(Tokens)),
            ),
            policy: Arc::new(move || Arc::clone(&snapshot)),
            clock: Arc::new(|| 1_000_000),
            throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
            audit: Arc::clone(&audit) as Arc<dyn AuditSink>,
            bookmarks: Arc::new(BookmarkKey::new(&dek)),
            max_token_lifetime_ms: Some(3_600_000),
            default_namespace: Namespace(1),
            admin: Some(Arc::clone(&echo) as Arc<dyn AdminExecutor>),
            admin_step_up: step_up,
            prepare: None,
            keys_unavailable: None,
            limits: None,
            certificate_revoked: None,
        });
        Rig {
            audit,
            echo,
            bootstrap,
            token: token.expose_token().to_string(),
            security,
            graph: Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1))),
        }
    }

    /// A session over TLS, from loopback or not: what a server configured
    /// as production is hands every connection.
    fn session(&self, loopback: bool) -> BoltServer {
        let g = Arc::clone(&self.graph);
        let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
            if (r, n) == (Realm(1), Namespace(1)) {
                Ok(Arc::clone(&g))
            } else {
                Err(ResolveError::NotServed)
            }
        });
        let mut s = BoltServer::routed(resolver, Arc::clone(&self.graph));
        s.set_security(Arc::clone(&self.security));
        s.set_peer_addr(if loopback { "127.0.0.1" } else { "10.0.0.9" }.into());
        s.set_transport(true, loopback);
        s
    }

    /// [`Rig::session`] told its transport is plaintext: what the tests of
    /// the plaintext policy drive, and no other test asks for.
    fn plaintext_session(&self, loopback: bool) -> BoltServer {
        let mut s = self.session(loopback);
        s.set_transport(false, loopback);
        s
    }

    /// [`Rig::plaintext_session`] on a server whose profile lets plaintext
    /// from loopback administer: `profile = "development"`.
    fn development_session(&self, loopback: bool) -> BoltServer {
        let mut s = self.plaintext_session(loopback);
        s.set_loopback_administers(true);
        s
    }

    fn calls(&self) -> u64 {
        self.echo.0.load(Ordering::Relaxed)
    }

    fn denials(&self) -> usize {
        self.audit
            .0
            .lock()
            .expect("lock")
            .iter()
            .filter(|(_, e)| matches!(e, AuditEvent::Denied { .. }))
            .count()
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
            other => panic!("no failure code: {other:?}"),
        },
        other => panic!("not a failure: {other:?}"),
    }
}

/// A failure's message.
fn why(fields: &[Value]) -> String {
    match fields.first() {
        Some(Value::Map(m)) => match m.get("message") {
            Some(Value::Str(said)) => said.clone(),
            other => panic!("no failure message: {other:?}"),
        },
        other => panic!("not a failure: {other:?}"),
    }
}

const V54: [u8; 20] = [0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn hello(sess: &mut BoltServer, extras: &[(&str, Value)]) {
    sess.feed(&V54).expect("handshake");
    assert_eq!(replies(&sess.feed(&msg(0x01, vec![map(extras)])).expect("hello"))[0].0, 0x70);
}

fn logon(sess: &mut BoltServer, scheme: &str, principal: &str, credentials: &str) -> (u8, Vec<Value>) {
    replies(
        &sess
            .feed(&msg(
                0x6A,
                vec![map(&[
                    ("scheme", s(scheme)),
                    ("principal", s(principal)),
                    ("credentials", s(credentials)),
                ])],
            ))
            .expect("logon"),
    )
    .remove(0)
}

/// A session over TLS, logged on with the bearer `token`.
fn bearer(rig: &Rig, loopback: bool, token: &str) -> BoltServer {
    logged_on(rig.session(loopback), token)
}

/// `sess`, past HELLO and logged on with the bearer `token`.
fn logged_on(mut sess: BoltServer, token: &str) -> BoltServer {
    hello(&mut sess, &[]);
    let (tag, m) = logon(&mut sess, "bearer", "", token);
    assert_eq!(tag, 0x70, "{token} logs on: {m:?}");
    sess
}

fn run(sess: &mut BoltServer, q: &str) -> Vec<(u8, Vec<Value>)> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    replies(&sess.feed(&b).expect("run"))
}

fn reset(sess: &mut BoltServer) {
    assert_eq!(replies(&sess.feed(&msg(0x0F, vec![])).expect("reset"))[0].0, 0x70);
}

/// Whose transactions `sess` is told of, its own statement's among them.
fn told_of(sess: &mut BoltServer) -> Vec<String> {
    let listed = run(sess, "SHOW TRANSACTIONS YIELD username");
    assert_eq!(listed[0].0, 0x70, "the listing: {listed:?}");
    let mut who: Vec<String> = listed
        .iter()
        .filter(|(tag, _)| *tag == 0x71)
        .map(|(_, f)| match f.first() {
            Some(Value::List(row)) => match row.first() {
                Some(Value::Str(who)) => who.clone(),
                other => panic!("no username: {other:?}"),
            },
            other => panic!("no record: {other:?}"),
        })
        .collect();
    who.sort();
    who
}

const KATE: &str = "kate||key_admin|strong";
const KATE_WEAK: &str = "kate||key_admin|weak";

// ─── The tests ──────────────────────────────────────────────────────────────

/// Over TLS, from anywhere. Plaintext from loopback is the development
/// profile's alone: see the two tests after this one.
#[test]
fn an_administrative_statement_needs_tls_and_its_refusal_is_on_the_record() {
    let rig = Rig::new(true);
    let mut plain = logged_on(rig.plaintext_session(false), KATE);
    let r = run(&mut plain, "SHOW ROLES");
    assert_eq!(r[0].0, 0x7F);
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden");
    assert!(why(&r[0].1).contains("TLS"), "refused for another reason: {r:?}");
    assert_eq!(rig.calls(), 0, "the executor never saw it");
    assert_eq!(rig.denials(), 1, "and the refusal is on the record");
    assert!(!plain.take_audit_tickets().is_empty(), "before the client learns of it");

    for loopback in [false, true] {
        let mut sess = bearer(&rig, loopback, KATE);
        let r = run(&mut sess, "SHOW ROLES");
        assert_eq!(r[0].0, 0x70, "over TLS, loopback={loopback}: {r:?}");
        assert_eq!(r[1].0, 0x71);
        assert_eq!(
            r[1].1[0],
            Value::List(vec![s("kate"), Value::Bool(true), Value::Bool(loopback)].into()),
            "the executor was told what the transport knows"
        );
    }
    assert_eq!(rig.calls(), 2);

    // Nor has an administrator its share of the transactions without TLS: it is
    // told of its own.
    let listed = Arc::new(StatementRegistry::new(0, Arc::new(|| 5_000)).with_transaction_ids([7; 32]));
    let on = |id: u64, mut sess: BoltServer, token: &str| {
        listed.open(id);
        sess.set_connection_id(id);
        sess.set_statements(Arc::clone(&listed));
        logged_on(sess, token)
    };
    let mut ada = on(1, rig.session(false), "ada|1|tenant_admin:1|strong");
    assert_eq!(replies(&ada.feed(&msg(0x11, vec![map(&[])])).expect("begin"))[0].0, 0x70, "BEGIN");
    for (id, who, token) in [(2, "ten", "ten|1|tenant_admin:1|strong"), (4, "ope", "ope||server_admin|strong")] {
        let mut plain = on(id, rig.plaintext_session(false), token);
        assert_eq!(told_of(&mut plain), [who], "without TLS {who} is told of other transactions than its own");
        let mut sess = on(id + 1, rig.session(false), token);
        assert_eq!(told_of(&mut sess), ["ada", who], "over TLS {who} is told of others than its circle's");
    }
}

/// Loopback confers nothing outside the development profile (decision D11):
/// a peer's address is all "loopback" is, and a proxy or sidecar on the same
/// host gives remote traffic that address. A stepped-up administrator over
/// plaintext from loopback is refused before the executor sees the
/// statement, by a refusal that names TLS and the profile, and the refusal
/// is on the record before the client hears of it.
#[test]
fn an_administrative_statement_over_plaintext_loopback_is_refused_outside_development() {
    let rig = Rig::new(true);
    let mut local = logged_on(rig.plaintext_session(true), KATE);
    let r = run(&mut local, "SHOW ROLES");
    assert_eq!(r[0].0, 0x7F, "an administrative statement over plaintext loopback ran: {r:?}");
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden");
    let Some(Value::Map(m)) = r[0].1.first() else {
        panic!("a failure carries a map: {r:?}");
    };
    let said = match m.get("message") {
        Some(Value::Str(s)) => s.clone(),
        other => panic!("no message: {other:?}"),
    };
    assert!(said.contains("TLS") && said.contains("development"), "the refusal names neither TLS nor the profile: {said}");
    assert_eq!(rig.calls(), 0, "the executor never saw it");
    assert_eq!(rig.denials(), 1, "and the refusal is on the record");
    assert!(!local.take_audit_tickets().is_empty(), "before the client learns of it");
}

/// Its twin: in the development profile the same statement from the same
/// peer runs, and its executor is told the transport was plaintext from
/// loopback. Off loopback the profile changes nothing.
#[test]
fn an_administrative_statement_over_plaintext_loopback_runs_in_the_development_profile() {
    let rig = Rig::new(true);
    let mut local = rig.development_session(true);
    hello(&mut local, &[]);
    assert_eq!(logon(&mut local, "bearer", "", KATE).0, 0x70);
    let r = run(&mut local, "SHOW ROLES");
    assert_eq!(r[0].0, 0x70, "the development profile refused plaintext from loopback: {r:?}");
    assert_eq!(
        r[1].1[0],
        Value::List(vec![s("kate"), Value::Bool(false), Value::Bool(true)].into()),
        "the executor was told what the transport knows"
    );
    let mut remote = rig.development_session(false);
    hello(&mut remote, &[]);
    assert_eq!(logon(&mut remote, "bearer", "", KATE).0, 0x70);
    let r = run(&mut remote, "SHOW ROLES");
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden", "the profile let plaintext off loopback administer");
    assert!(why(&r[0].1).contains("TLS"), "refused for another reason: {r:?}");
    assert_eq!(rig.calls(), 1);
}

/// The bootstrap token is accepted over plaintext only in the development
/// profile, loopback or not (decision D11), and is refused before it is
/// checked: a plaintext attempt does not spend it, says what to change, and
/// is on the record.
#[test]
fn the_bootstrap_token_over_plaintext_loopback_is_refused_outside_development_without_being_spent() {
    let rig = Rig::new(true);
    let mut local = rig.plaintext_session(true);
    hello(&mut local, &[]);
    let (tag, m) = logon(&mut local, "basic", BOOTSTRAP_PRINCIPAL, &rig.token);
    assert_eq!(tag, 0x7F, "the bootstrap token opened a session over plaintext: {m:?}");
    assert!(rig.bootstrap.is_armed(1_000_000), "a plaintext attempt spent the token");
    let Some(Value::Map(m)) = m.first() else {
        panic!("a failure carries a map: {m:?}");
    };
    assert_eq!(m.get("code"), Some(&s("Neo.ClientError.Security.Unauthorized")));
    match m.get("message") {
        Some(Value::Str(said)) => assert!(
            said.contains("TLS") && said.contains("development"),
            "the refusal names neither TLS nor the profile: {said}"
        ),
        other => panic!("no message: {other:?}"),
    }
    assert!(
        rig.audit.0.lock().expect("lock").iter().any(|(_, e)| matches!(
            e,
            AuditEvent::AuthFailed { reason, .. } if reason.contains("plaintext")
        )),
        "and it is on the record"
    );

    // In the development profile it opens the session over plaintext from
    // loopback, as it does over TLS in every profile.
    let mut dev = rig.development_session(true);
    hello(&mut dev, &[]);
    let (tag, m) = logon(&mut dev, "basic", BOOTSTRAP_PRINCIPAL, &rig.token);
    assert_eq!(tag, 0x70, "the development profile refused the bootstrap token over plaintext: {m:?}");
    assert!(!rig.bootstrap.is_armed(1_000_000), "one session, then it is spent");
    assert_eq!(run(&mut dev, "SHOW ROLES")[0].0, 0x70, "the bootstrap session administers");
}

#[test]
fn an_administrative_statement_without_step_up_is_refused() {
    let rig = Rig::new(true);
    let mut weak = bearer(&rig, false, KATE_WEAK);
    let r = run(&mut weak, "ROTATE KEYS FOR REALM 1");
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden");
    assert!(why(&r[0].1).contains("stepped-up authentication"), "refused for another reason: {r:?}");
    assert_eq!(rig.calls(), 0);
    assert_eq!(rig.denials(), 1);
    let mut strong = bearer(&rig, false, KATE);
    assert_eq!(run(&mut strong, "ROTATE KEYS FOR REALM 1")[0].0, 0x70);

    // With step-up off — a weakened default — the same principal is heard.
    let lax = Rig::new(false);
    let mut weak = bearer(&lax, false, KATE_WEAK);
    assert_eq!(run(&mut weak, "ROTATE KEYS FOR REALM 1")[0].0, 0x70);
}

#[test]
fn an_administrative_statement_is_refused_inside_an_explicit_transaction() {
    let rig = Rig::new(true);
    let mut sess = bearer(&rig, false, KATE);
    assert_eq!(replies(&sess.feed(&msg(0x11, vec![map(&[])])).expect("begin"))[0].0, 0x70);
    let r = run(&mut sess, "DESTROY KEYS FOR REALM 1");
    assert_eq!(
        code(&r[0].1),
        "Neo.ClientError.Transaction.ForbiddenDueToTransactionType"
    );
    assert_eq!(rig.calls(), 0);
    let mut alone = bearer(&rig, false, KATE);
    assert_eq!(run(&mut alone, "DESTROY KEYS FOR REALM 1")[0].0, 0x70, "the control: on its own it runs");
    assert_eq!(rig.calls(), 1);
}

#[test]
fn the_executor_records_before_it_answers_and_its_refusal_reaches_the_client_as_given() {
    let rig = Rig::new(true);
    let mut sess = bearer(&rig, false, KATE);
    let _ = sess.take_audit_tickets();
    assert_eq!(run(&mut sess, "SHOW REQUESTS")[0].0, 0x70);
    assert!(
        rig.audit
            .0
            .lock()
            .expect("lock")
            .iter()
            .any(|(who, e)| who.as_deref() == Some("kate") && matches!(e, AuditEvent::Ddl { .. })),
        "the statement is on the record, acted by its principal"
    );
    // Durable before the executor went on (remediation plan M29), so the
    // change it records follows its record even across a crash, and the
    // reply is left nothing to wait on.
    assert!(
        rig.audit.1.lock().expect("lock").iter().any(|e| matches!(e, AuditEvent::Ddl { .. })),
        "the executor went on before its record was durable"
    );
    assert!(sess.take_audit_tickets().is_empty(), "a durable record left a ticket for the reply");
    let r = run(&mut sess, "DROP ROLE refuse");
    assert_eq!(code(&r[0].1), "Neo.ClientError.Statement.SemanticError");
}

#[test]
fn the_bootstrap_token_is_refused_off_loopback_without_being_spent() {
    let rig = Rig::new(true);
    let mut remote = rig.session(false);
    hello(&mut remote, &[]);
    let (tag, _) = logon(&mut remote, "basic", BOOTSTRAP_PRINCIPAL, &rig.token);
    assert_eq!(tag, 0x7F);
    assert!(rig.bootstrap.is_armed(1_000_000), "a remote attempt does not spend it");
    assert!(
        rig.audit.0.lock().expect("lock").iter().any(|(_, e)| matches!(
            e,
            AuditEvent::AuthFailed { reason, .. } if reason.contains("off loopback")
        )),
        "and it is on the record"
    );

    // Over TLS from loopback (plaintext is the development profile's alone).
    let mut local = rig.session(true);
    hello(&mut local, &[]);
    let (tag, m) = logon(&mut local, "basic", BOOTSTRAP_PRINCIPAL, &rig.token);
    assert_eq!(tag, 0x70, "{m:?}");
    assert!(!rig.bootstrap.is_armed(1_000_000), "one session, then it is spent");
    // The bootstrap session administers — without a step-up, the one
    // exception — and reads nothing.
    assert_eq!(run(&mut local, "SHOW ROLES")[0].0, 0x70);
    let r = run(&mut local, "MATCH (n) RETURN n");
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden");
    assert!(why(&r[0].1).contains("bound to no graph"), "refused for another reason: {r:?}");

    let mut again = rig.session(true);
    hello(&mut again, &[]);
    assert_eq!(logon(&mut again, "basic", BOOTSTRAP_PRINCIPAL, &rig.token).0, 0x7F);
}

#[test]
fn an_administrator_who_reads_nothing_logs_on_to_no_graph_and_reads_nothing() {
    let rig = Rig::new(true);
    let mut sess = bearer(&rig, false, KATE);
    for q in ["MATCH (n) RETURN n", "CREATE (:X)", "CREATE INDEX FOR (n:X) ON (n.p)"] {
        let r = run(&mut sess, q);
        assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden", "{q}");
        assert!(why(&r[0].1).contains("bound to no graph"), "{q}: refused for another reason: {r:?}");
        reset(&mut sess);
    }
    // Naming a graph it cannot read is refused as before.
    let mut named = rig.session(false);
    hello(&mut named, &[("realm", Value::Int(1)), ("namespace", Value::Int(1))]);
    let (tag, said) = logon(&mut named, "bearer", "", KATE);
    assert!(tag == 0x7F && why(&said).contains("may not open the requested graph"), "{said:?}");
    // And a principal with no rights and no graph is refused at LOGON.
    let mut nobody = rig.session(false);
    hello(&mut nobody, &[]);
    let (tag, said) = logon(&mut nobody, "bearer", "", "nobody|||strong");
    assert!(tag == 0x7F && why(&said).contains("may not open the requested graph"), "{said:?}");
}

#[test]
fn with_authentication_off_an_administrative_statement_is_refused() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let g2 = Arc::clone(&g);
    let resolver: Arc<GraphResolver> = Arc::new(move |_: Realm, _: Namespace| Ok(Arc::clone(&g2)));
    let mut sess = BoltServer::routed(resolver, g);
    sess.feed(&V54).expect("handshake");
    assert_eq!(
        replies(&sess.feed(&msg(0x01, vec![map(&[("user_agent", s("t/1"))])])).expect("hello"))[0].0,
        0x70
    );
    let _ = replies(&sess.feed(&msg(0x6A, vec![map(&[("scheme", s("none"))])])).expect("logon"));
    let r = run(&mut sess, "GRANT ROLE security_admin TO USER 'mallory'");
    assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden");
    assert!(why(&r[0].1).contains("a database that authenticates its sessions"), "refused for another reason: {r:?}");
}

/// With authentication off, a driver's `LOGON` is answered as it always was,
/// whatever credential it carries — so a driver configured with one connects
/// — and the credential is ignored: no principal is bound, the session is not
/// authenticated, nothing is recorded under the name it gave, and every
/// administrative statement is refused.
#[test]
fn with_authentication_off_a_logon_credential_binds_no_principal() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let g2 = Arc::clone(&g);
    let resolver: Arc<GraphResolver> = Arc::new(move |_: Realm, _: Namespace| Ok(Arc::clone(&g2)));
    let mut sess = BoltServer::routed(resolver, g);
    hello(&mut sess, &[("user_agent", s("t/1"))]);
    let (tag, m) = logon(&mut sess, "basic", "alice", "pw");
    assert_eq!(tag, 0x70, "a driver's LOGON with a credential was refused: {m:?}");
    assert!(!sess.is_authenticated(), "the credential authenticated the session");
    assert!(sess.principal().is_none(), "the credential bound a principal");
    for q in ["GRANT ROLE security_admin TO USER 'alice'", "SHOW ROLES"] {
        let r = run(&mut sess, q);
        assert_eq!(r[0].0, 0x7F, "{q}: an administrative statement ran on an ignored credential: {r:?}");
        assert_eq!(code(&r[0].1), "Neo.ClientError.Security.Forbidden", "{q}");
        assert!(why(&r[0].1).contains("a database that authenticates its sessions"), "{q}: refused for another reason: {r:?}");
        reset(&mut sess);
    }
    assert!(sess.take_audit_tickets().is_empty(), "a record was taken under the credential's name");
    assert_eq!(run(&mut sess, "RETURN 1").last().map(|r| r.0), Some(0x70), "and the session runs statements");
    assert!(sess.principal().is_none());
}

/// An executor's refusal for a key its custodian could not produce
/// (remediation plan M36) reaches the client as a statement's does: its code
/// and what it was doing, "keys unavailable" and the reference the server's
/// hook gives for the custodian's answer — never the answer, which names the
/// custodian's layout and its keys. The refusal that opens the reference is
/// on the record, filed under the realm whose key it was, and one told a
/// reference already given is not. Without a hook the client is told only
/// that the keys are unavailable.
#[test]
fn an_executors_refusal_for_unavailable_keys_names_only_a_reference() {
    let rig = Rig::new(true);
    let causes = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&causes);
    let mut hooked = SessionSecurity::clone(&rig.security);
    hooked.keys_unavailable = Some(Arc::new(move |realm: Realm, cause: &str| {
        let mut seen = seen.lock().expect("lock");
        seen.push((realm, cause.to_string()));
        engram_bolt::KeysUnavailable {
            reference: [0xab; 6],
            first: seen.len() == 1,
        }
    }));
    let session = |security: SessionSecurity| {
        let mut sess = rig.session(false);
        sess.set_security(Arc::new(security));
        hello(&mut sess, &[]);
        assert_eq!(logon(&mut sess, "bearer", "", KATE).0, 0x70);
        sess
    };
    let mut sess = session(hooked);
    for _ in 0..2 {
        let r = run(&mut sess, "DROP ROLE custodian");
        assert_eq!(r[0].0, 0x7F);
        assert_eq!(code(&r[0].1), "Neo.TransientError.General.DatabaseUnavailable");
        let Some(Value::Map(m)) = r[0].1.first() else {
            panic!("a failure carries a map: {r:?}");
        };
        assert_eq!(
            m.get("message"),
            Some(&s("the column key: keys unavailable (reference abababababab; quote it to the operator); retry"))
        );
        reset(&mut sess);
    }
    assert_eq!(
        causes.lock().expect("lock").clone(),
        vec![(Realm(7), CUSTODIAN_SAID.to_string()); 2],
        "the hook hears the custodian's answer, under the realm whose key it was"
    );
    let unavailable: Vec<Realm> = rig
        .audit
        .0
        .lock()
        .expect("lock")
        .iter()
        .filter_map(|(who, e)| match e {
            // With the reference the client was told.
            AuditEvent::Key { op, key_realm, reference: Some([0xab, 0xab, 0xab, 0xab, 0xab, 0xab]), .. }
                if op == "unavailable" && who.as_deref() == Some("kate") =>
            {
                Some(*key_realm)
            }
            _ => None,
        })
        .collect();
    assert_eq!(unavailable, vec![Realm(7)], "the refusal that opened the reference is on the record, once");

    let mut bare = SessionSecurity::clone(&rig.security);
    bare.keys_unavailable = None;
    let mut sess = session(bare);
    let r = run(&mut sess, "DROP ROLE custodian");
    assert_eq!(code(&r[0].1), "Neo.TransientError.General.DatabaseUnavailable");
    let Some(Value::Map(m)) = r[0].1.first() else {
        panic!("a failure carries a map: {r:?}");
    };
    assert_eq!(m.get("message"), Some(&s("the column key: keys unavailable; retry")));
}

/// An administrative statement runs under a key view of its own that
/// reaches no row (remediation plan NEW-1's follow-up, L-1410): its executor
/// reaches the catalogue, and a graph's administration, through views of
/// their own. A store access it makes outside them, once the store's boot
/// has completed, is refused by name — the statement fails with it — and the
/// session goes on. Run with no view at all, such a read was refused by a
/// panic that ended the worker's session, as `DROP REALM`'s once did.
#[test]
fn an_administrative_statement_that_reaches_the_store_outside_its_executors_views_fails_by_name() {
    let rig = Rig::new(true);
    let mut sess = bearer(&rig, false, KATE);
    let r = run(&mut sess, "DROP ROLE unviewed");
    assert_eq!(r[0].0, 0x7F, "a read outside every view was answered: {r:?}");
    let message = match r[0].1.first() {
        Some(Value::Map(m)) => match m.get("message") {
            Some(Value::Str(s)) => s.clone(),
            other => panic!("no failure message: {other:?}"),
        },
        other => panic!("not a failure: {other:?}"),
    };
    assert!(message.contains("key view"), "the refusal does not name what refused it: {message}");
    reset(&mut sess);
    let r = run(&mut sess, "SHOW ROLES");
    assert_eq!(r[0].0, 0x70, "the session did not go on: {r:?}");
}

/// A refusal under a view the executor nested in the statement's own is
/// the executor's to answer, and it answers it: a key unavailable mid-run
/// as the transient refusal that says so, with its reference, and a count it
/// could not read as not known. Handed up to the statement's view, the
/// refusal replaced whatever the executor answered with an unknown error
/// carrying the store's whole text, which is the operator's, losing the
/// reference and the record of the key unavailable; and every catalogue
/// read after it in the statement was refused.
#[test]
fn a_refusal_the_executor_answers_under_a_view_of_its_own_stays_its_answer() {
    let rig = Rig::new(true);
    let mut sess = bearer(&rig, false, KATE);
    let r = run(&mut sess, "DROP ROLE nested");
    assert_eq!(r[0].0, 0x7F, "the executor's refusal was not answered: {r:?}");
    assert_eq!(
        code(&r[0].1),
        "Neo.TransientError.General.DatabaseUnavailable",
        "a key unavailable, which the executor answered, was answered as another failure: {r:?}"
    );
    let Some(Value::Map(m)) = r[0].1.first() else {
        panic!("a failure carries a map: {r:?}");
    };
    assert_eq!(m.get("message"), Some(&s("the column key: keys unavailable; retry")));
    reset(&mut sess);
    let r = run(&mut sess, "DROP ROLE nested_answered");
    assert_eq!(r[0].0, 0x70, "a count the executor answered as not known failed the statement: {r:?}");
    let record = r.iter().find(|(tag, _)| *tag == 0x71).map(|(_, fields)| fields.clone());
    assert_eq!(
        record,
        Some(vec![Value::List(vec![Value::Bool(true), Value::Null, Value::Bool(true)].into())]),
        "the nested read was not refused, or the statement's own view was refused with it: {r:?}"
    );
}
