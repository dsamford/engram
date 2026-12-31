#![allow(clippy::disallowed_methods)]
//! `AUDIT READS`: what a statement decrypted of an audited property is on the record, whatever the
//! statement came to. A text it sends to an embedding provider is sent before anybody knows how the
//! statement ends: one whose column's key is rotated meanwhile is refused as one to run again
//! (`Neo.TransientError.Transaction.Outdated`), and has read, and sent, what it had read. Run
//! again, it reads again, and that is a record of its own.

use std::collections::{BTreeMap, BTreeSet};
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
use engram_graph::embed::{EmbedError, Embedded, Embedder};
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

/// Keeps every record.
#[derive(Default)]
struct Trail(Mutex<Vec<AuditEvent>>);

impl Trail {
    /// The values each access record of `secret` counts, in order.
    fn reads(&self) -> Vec<u64> {
        let taken = self.0.lock().expect("lock");
        let of = |e: &AuditEvent| match e {
            AuditEvent::DataAccess { property, rows, .. } if property.0 == "1/1/secret" => Some(*rows),
            _ => None,
        };
        taken.iter().filter_map(of).collect()
    }
}

impl AuditSink for Trail {
    fn record(&self, _: u64, _: Realm, _: Option<&Principal>, e: AuditEvent) -> Result<Option<AuditTicket>, AuditRefused> {
        self.0.lock().expect("lock").push(e);
        Ok(None)
    }
}

/// `src`, a write by one who holds the column.
fn write(graph: &Graph, src: &str) {
    let all = ColumnGrants { decrypt: ["secret".to_string()].into_iter().collect(), search: BTreeSet::new() };
    let src = parse_statement(src).expect("parses");
    let wrote = graph.with_columns(&all, || engram_graph::run_query(graph, &src, BTreeMap::new()));
    wrote.expect("keys").0.expect("written");
}

/// What an embedding provider meets.
enum Meets {
    /// Nothing: it answers.
    Nothing,
    /// The column's catalogue moves to this one, and `bob`'s secret is written under it.
    AChange(Arc<Graph>, ColumnCatalog),
    /// It is down.
    AnOutage,
}

/// An embedding provider that keeps what it was sent, and meets what `next` says, once.
struct Provider {
    sent: Mutex<Vec<String>>,
    next: Mutex<Meets>,
}

impl Embedder for Provider {
    fn embed(&self, texts: &[String], _: Option<&str>) -> Result<Embedded, EmbedError> {
        self.sent.lock().expect("lock").extend(texts.iter().cloned());
        let meets = std::mem::replace(&mut *self.next.lock().expect("lock"), Meets::Nothing);
        match meets {
            Meets::Nothing => {}
            Meets::AnOutage => return Err(EmbedError::Unavailable("down".into())),
            Meets::AChange(graph, columns) => {
                graph.set_columns(columns).expect("the columns");
                // Another session's, on a thread of its own.
                std::thread::scope(|s| {
                    s.spawn(|| write(&graph, "CREATE (:Emp {name: 'bob', secret: 'the attic'})")).join().expect("the writer");
                });
            }
        }
        Ok(Embedded { space: "test@1".into(), vectors: texts.iter().map(|_| vec![0.5, 1.0]).collect() })
    }
}

/// What a test holds.
struct Rig {
    trail: Arc<Trail>,
    session: BoltServer,
    provider: Arc<Provider>,
    graph: Arc<Graph>,
    /// The catalogue with the column's next key generation named.
    rotated: ColumnCatalog,
}

/// A graph whose `secret` is an encrypted column with `AUDIT READS`, `eve`'s in it, with a
/// provider, and a session of `u`, who may read the graph and decrypt the column.
fn rig() -> Rig {
    let rng = Arc::new(DeterministicKeyRng::from_seed(31));
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [3; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng.clone(),
        KeyRingConfig::default(),
    ));
    ring.provision(REALM, 1).expect("tenant key");
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    let graph = Arc::new(Graph::new(store, REALM, NS));
    let key = || ring.create_column_key(REALM, 1).expect("column key");
    let (first, next) = (key(), key());
    let named = |keys| {
        let secret = ColumnDef { mode: Mode::Randomized, keys, audit_reads: true, state: ColumnPhase::Active };
        let mut columns = ColumnCatalog::default();
        columns.columns.insert("secret".to_string(), secret);
        columns
    };
    graph.set_columns(named(vec![first])).expect("columns");
    write(&graph, "CREATE (:Emp {name: 'eve', secret: 'the cellar'})");
    let provider = Arc::new(Provider { sent: Mutex::default(), next: Mutex::new(Meets::Nothing) });
    graph.set_embedder("p", Some(Arc::clone(&provider) as Arc<dyn Embedder>));

    let mut snap = PolicySnapshot::new();
    snap.declare_role("r", None).expect("role");
    for (action, resource) in [
        (Action::Read, Resource::Namespace(REALM, NS)),
        (Action::Decrypt, Resource::Property { realm: REALM, ns: NS, property: "secret".into() }),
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
    let mut s = BoltServer::routed(resolver, Arc::clone(&graph));
    s.set_security(security);
    s.set_peer_addr("10.0.0.7".into());
    s.feed(&V54).expect("handshake");
    assert_eq!(replies(&s.feed(&msg(0x01, vec![map(&[])])).expect("hello"))[0].0, 0x70, "HELLO");
    let r = replies(
        &s.feed(&msg(0x6A, vec![map(&[("scheme", st("basic")), ("principal", st("u")), ("credentials", st("pw"))])]))
            .expect("logon"),
    );
    assert_eq!(r[0].0, 0x70, "u logs on: {r:?}");
    Rig { trail, session: s, provider, graph, rotated: named(vec![first, next]) }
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

/// Sends `eve`'s secret to the provider, and then reads `bob`'s.
const SEND: &str = "MATCH (n:Emp {name: 'eve'}) RETURN size(toFloatList(ai.text.embed(n.secret, 'p'))) AS v \
                    UNION ALL MATCH (m:Emp {name: 'bob'}) RETURN m.secret AS v";

#[test]
fn a_statement_refused_as_one_to_run_again_has_its_reads_on_the_record() {
    // The column stays under AUDIT READS, or is out from under it by the change that refuses the
    // statement: it read what it read while it was.
    for stays in [true, false] {
        let Rig { trail, mut session, provider, graph, mut rotated } = rig();
        rotated.columns.get_mut("secret").expect("the column").audit_reads = stays;
        *provider.next.lock().expect("lock") = Meets::AChange(graph, rotated);
        let r = run(&mut session, SEND);
        assert_eq!(*provider.sent.lock().expect("lock"), ["the cellar"], "the premise: the secret was sent: {r:?}");
        assert_eq!(code(&r[0].1), "Neo.TransientError.Transaction.Outdated", "the premise: refused as one to run again: {r:?}");
        let reads = trail.reads();
        assert_eq!(reads.len(), 1, "a secret was sent and its read is not on the record, stays {stays}: {reads:?}");
        assert!(reads[0] >= 1, "{reads:?}");

        // Run again it reads again: a record of its own, where the column is under AUDIT READS
        // still.
        let reset = replies(&session.feed(&msg(0x0F, vec![])).expect("reset"));
        assert_eq!(reset[0].0, 0x70, "{reset:?}");
        let r = run(&mut session, SEND);
        assert_eq!(r.iter().filter(|(tag, _)| *tag == 0x71).count(), 2, "answered: {r:?}");
        assert_eq!(trail.reads().len(), if stays { 2 } else { 1 }, "two reads are not two records, stays {stays}");
    }
}

/// The control: a statement that fails for another reason after it sent the text.
#[test]
fn a_statement_that_fails_after_it_sent_a_text_has_its_reads_on_the_record() {
    let Rig { trail, mut session, provider, .. } = rig();
    *provider.next.lock().expect("lock") = Meets::AnOutage;
    let r = run(&mut session, SEND);
    assert_eq!(r[0].0, 0x7F, "the premise: the provider is down: {r:?}");
    assert_eq!(*provider.sent.lock().expect("lock"), ["the cellar"], "the premise: the secret was sent");
    assert_eq!(trail.reads().len(), 1, "a failed statement's reads are not on the record: {:?}", trail.reads());
}
