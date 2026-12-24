#![allow(clippy::disallowed_methods)]
//! A statement that met a value it cannot read because the graph's encrypted
//! properties moved since it began is refused once it has run (ledger
//! L-1899), as `Neo.TransientError.Transaction.Outdated`, which a driver's
//! managed transaction runs again. That is right where nothing it wrote was
//! published: an explicit transaction rolls back, and serialisable
//! autocommit buffers a statement's writes and commits them only once it is
//! answered. With serialisable autocommit off, as `--bulk-ingest` sets it, a
//! statement that may write runs with no transaction around it, and each
//! write is published as it runs: told to run again, its driver applied its
//! writes twice (ledger L-1920). Such a statement is refused with a code no
//! driver retries, saying its writes were published.
//!
//! The move is made deterministic with the statement read hook: at the
//! statement's first read between its look at the catalogue of encrypted
//! properties and its read of the store, `salary` is encrypted and another
//! session writes `ann`'s salary again, sealed under it, as an `ENCRYPT`'s
//! backfill or a writer lands in production.
//!
//! The same holds for every other refusal a driver retries, answered once a
//! statement's writes took effect (ledger L-1947): a result held past its
//! principal's allowance, an audited read whose record the trail refused —
//! with serialisable autocommit on too, where the statement's transaction
//! had already committed — an embedding provider that could not answer, a
//! key that could not be had inside the statement, and an administrative
//! statement's result held once its executor ran. And a schema statement,
//! which writes as it runs whatever transaction is open, refused once its
//! declaration was made (ledger L-1950). A statement whose writes took no
//! effect is still told to run again.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use engram_audit::AuditEvent;
use engram_authz::{
    Action, AuthError, AuthMethod, Authenticator, Credentials, Effect, Grant, LoginThrottle, PolicySnapshot,
    Principal, PrincipalParts, Resource, ThrottleConfig,
};
use engram_bolt::{
    AdminContext, AdminExecutor, AdminRefusal, AuditRefused, AuditSink, AuditTicket, BookmarkKey, BoltServer, Decoder,
    GraphResolver, Pack, ResolveError, ResultLedger, SessionSecurity, Taken, result_bytes,
};
use engram_crypto::column::Mode;
use engram_crypto::{Dek, KeyEpoch, KeyId, KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{AdminCmd, Value, parse_statement};
use engram_graph::embed::{EmbedError, Embedded, Embedder};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, QueryResult, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const SUCCESS: u8 = 0x70;
const FAILURE: u8 = 0x7F;
const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;

/// The 6.x driver's handshake: manifest v1, then the pick of 6.0.
const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, // magic
    0x00, 0x00, 0x01, 0xFF, // manifest v1
    0x00, 0x08, 0x08, 0x05, // 5.8 back to 5.0
    0x00, 0x02, 0x04, 0x04, // 4.4 back to 4.2
    0x00, 0x00, 0x00, 0x03, // 3.0
];
const PICK_6_0: [u8; 5] = [0x00, 0x00, 0x00, 0x06, 0x00];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encodes");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn empty_map() -> Pack {
    Pack::Value(Value::Map(BTreeMap::new()))
}

/// Every reply in `bytes`, as (tag, its first field as a map).
fn replies(bytes: &[u8]) -> Vec<(u8, BTreeMap<String, Value>)> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes(bytes[at..at + 2].try_into().expect("2")) as usize;
        at += 2;
        if size == 0 {
            if !payload.is_empty() {
                let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                    panic!("a reply that is not a structure");
                };
                let m = match fields.into_iter().next().map(|f| f.into_value()) {
                    Some(Ok(Value::Map(m))) => m,
                    _ => BTreeMap::new(),
                };
                out.push((tag, m));
                payload.clear();
            }
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

fn session(g: &Arc<Graph>) -> BoltServer {
    let mut s = BoltServer::shared(Arc::clone(g));
    s.feed(&DRIVER_HANDSHAKE).expect("handshake");
    s.feed(&PICK_6_0).expect("pick");
    for tag in [HELLO, LOGON] {
        let r = replies(&s.feed(&msg(tag, vec![empty_map()])).expect("feed"));
        assert_eq!(r[0].0, SUCCESS, "{tag:#x} succeeds: {r:?}");
    }
    s
}

fn run_over_bolt(s: &mut BoltServer, q: &str) -> Vec<(u8, BTreeMap<String, Value>)> {
    let mut bytes = msg(RUN, vec![Pack::Value(Value::Str(q.into())), empty_map(), empty_map()]);
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    bytes.extend(msg(PULL, vec![Pack::Value(Value::Map(pull))]));
    replies(&s.feed(&bytes).expect("run+pull"))
}

fn text<'a>(m: &'a BTreeMap<String, Value>, k: &str) -> &'a str {
    match m.get(k) {
        Some(Value::Str(s)) => s,
        other => panic!("`{k}` is not a string: {other:?}"),
    }
}

/// A graph of realm 7 over a store sealed at rest, nothing encrypted yet,
/// with serialisable autocommit as `serialisable` says, and its ring.
fn graph(serialisable: bool) -> (Arc<Graph>, Arc<KeyRing>) {
    let (store, ring, _) = sealed_store();
    let g = Graph::new(store, Realm(7), Namespace(1));
    g.set_serialisable_autocommit(serialisable);
    (Arc::new(g), ring)
}

/// A store sealed at rest under a ring holding realm 7's key, the ring, and
/// the key table it reads a key it does not hold from.
fn sealed_store() -> (Store, Arc<KeyRing>, Arc<MemoryKeyTable>) {
    let rng = Arc::new(SystemKeyRng::new());
    let table = Arc::new(MemoryKeyTable::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::clone(&table) as Arc<dyn engram_crypto::KeyTable>,
        rng,
        KeyRingConfig::default(),
    ));
    let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
    ring.provision(Realm(7), 1).expect("tenant key");
    (store, ring, table)
}

/// `q`, a statement of its own run by a session holding no grant.
fn statement(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    g.with_columns(&ColumnGrants::default(), || run_query(g, &stmt, BTreeMap::new()).map(|r| r.rows))
        .expect("keys")
        .0
        .unwrap_or_else(|e| panic!("{q}: {e}"))
}

/// `q`, a schema statement of its own run by a session holding no grant:
/// its rows.
fn schema(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let stmt = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    g.with_columns(&ColumnGrants::default(), || engram_graph::run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows))
        .expect("keys")
        .0
        .unwrap_or_else(|e| panic!("{q}: {e}"))
}

/// How many times `ann` has been paid: what [`PAY`] counts.
fn paid(g: &Graph) -> i64 {
    match statement(g, "MATCH (n:P {name: 'ann'}) RETURN n.paid").as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(n)] => *n,
            [Value::Null] => 0,
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

/// Where the next statement's read has looked at the catalogue and not yet
/// read the store, `salary` is encrypted and `ann`'s salary is written again
/// by another session, sealed under it. Returns whether the hook ran.
fn encrypt_under_the_read(ring: &KeyRing) -> Arc<AtomicBool> {
    let mut encrypting = ColumnCatalog::default();
    let key = ring.create_column_key(Realm(7), 1).expect("salary's column key");
    encrypting.columns.insert(
        "salary".to_string(),
        ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Pending },
    );
    let ran = Arc::new(AtomicBool::new(false));
    let ran2 = Arc::clone(&ran);
    engram_graph::set_statement_read_race_hook_for_test(Some(Box::new(move |g: &Graph| {
        ran2.store(true, Ordering::SeqCst);
        g.set_columns(encrypting).expect("salary encrypted");
        std::thread::scope(|s| {
            s.spawn(|| statement(g, "MATCH (n:P {name: 'ann'}) SET n.salary = 100")).join().expect("the writer");
        });
    })));
    ran
}

/// A write that reads `salary` once it has written, and that counts: applied
/// twice, `ann` is paid twice.
const PAY: &str = "MATCH (n:P) SET n.paid = coalesce(n.paid, 0) + 1 RETURN n.salary";

/// What `q` answers over Bolt on a fresh session of `g` while `salary` is
/// encrypted under its read: its failure's code and message, or `None` when
/// it was answered.
fn run_across_an_encrypt(g: &Arc<Graph>, ring: &KeyRing, q: &str) -> Option<(String, String)> {
    statement(g, "CREATE (:P {name: 'ann', salary: 100})");
    let mut s = session(g);
    let ran = encrypt_under_the_read(ring);
    let r = run_over_bolt(&mut s, q);
    engram_graph::set_statement_read_race_hook_for_test(None);
    assert!(ran.load(Ordering::SeqCst), "the fixture: the ENCRYPT did not land in the statement's read: {r:?}");
    r.iter()
        .find(|(t, _)| *t == FAILURE)
        .map(|(_, m)| (text(m, "code").to_string(), text(m, "message").to_string()))
}

/// With serialisable autocommit off, the statement's write was published as
/// it ran: it is refused as what it is, never as one to run again, and says
/// its writes were published. `ann` was paid once.
#[test]
fn a_write_refused_after_it_published_is_not_told_to_run_again() {
    let (g, ring) = graph(false);
    let Some((code, said)) = run_across_an_encrypt(&g, &ring, PAY) else {
        panic!("the premise: a statement that read a value sealed under a property encrypted since it began was answered");
    };
    assert_eq!(paid(&g), 1, "the premise: with serialisable autocommit off, the statement's write was published");
    assert!(
        !code.starts_with("Neo.TransientError."),
        "a statement whose writes were published as it ran was told to run again, which a driver does, writing \
         them twice: {code}: {said}"
    );
    assert_eq!(code, "Neo.ClientError.Statement.ExecutionFailed", "{said}");
    assert!(said.contains("encrypted properties changed"), "the refusal does not say why: {said}");
    assert!(said.contains("published"), "the refusal does not say its writes were published: {said}");
}

/// The controls. With serialisable autocommit on, the statement's writes are
/// buffered: refused, nothing was published and it is one to run again; or,
/// re-run on the conflict the other session's write made, it is answered and
/// wrote once. And a statement that cannot write, with serialisable
/// autocommit off, published nothing, and is still one to run again.
#[test]
fn a_statement_that_published_nothing_is_still_one_to_run_again() {
    let (g, ring) = graph(true);
    match run_across_an_encrypt(&g, &ring, PAY) {
        Some((code, said)) => {
            assert_eq!(code, "Neo.TransientError.Transaction.Outdated", "{said}");
            assert_eq!(paid(&g), 0, "a refused serialisable statement published its write");
        }
        None => assert_eq!(paid(&g), 1, "a serialisable statement answered once paid other than once"),
    }

    let (g, ring) = graph(false);
    let Some((code, said)) = run_across_an_encrypt(&g, &ring, "MATCH (n:P) RETURN n.salary") else {
        panic!("the premise: a read of a value sealed under a property encrypted since it began was answered");
    };
    assert_eq!(code, "Neo.TransientError.Transaction.Outdated", "a read that published nothing: {said}");
}

// ── The other refusals a driver retries (ledger L-1947) ─────────────────────

/// What a failure the drivers' managed transactions run again begins with.
const TRANSIENT: &str = "Neo.TransientError.";

/// The code a statement refused once its writes took effect is answered
/// with: one no driver retries.
const TOOK_EFFECT: &str = "Neo.ClientError.Statement.ExecutionFailed";

/// How many rows `q`, a count, counts.
fn count(g: &Graph, q: &str) -> i64 {
    match statement(g, q).as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(n)] => *n,
            other => panic!("{q}: {other:?}"),
        },
        other => panic!("{q}: {other:?}"),
    }
}

/// The failure among `replies`: its code and message.
fn failure(replies: &[(u8, BTreeMap<String, Value>)]) -> (String, String) {
    let Some((_, m)) = replies.iter().find(|(t, _)| *t == FAILURE) else {
        panic!("the statement was answered: {replies:?}");
    };
    (text(m, "code").to_string(), text(m, "message").to_string())
}

/// That a statement answered `code: said` once its writes took effect, as
/// `took` says they did, was not told to run again, and said so: neither by
/// its code nor by its message, which keeps why it was refused without the
/// advice to retry that the transient refusal carried.
fn not_told_to_run_again(code: &str, said: &str, took: &str) {
    assert!(
        !code.starts_with(TRANSIENT),
        "a statement whose writes took effect was told to run again, which a driver does, writing them twice: \
         {code}: {said}"
    );
    assert_eq!(code, TOOK_EFFECT, "{said}");
    assert!(said.contains(took), "the refusal does not say what took effect ({took}): {said}");
    assert!(
        !said.to_lowercase().contains("retry") && !said.contains("run the query again"),
        "the refusal of a statement whose writes took effect still advises a retry, against its own word that it \
         is not one to run again: {said}"
    );
}

/// `u`, password `pw`: a principal of realm 7 holding role `r`.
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
                realms: [Realm(7)].into_iter().collect(),
                roles: ["r".to_string()].into_iter().collect(),
                authenticated_at_ms: now_ms,
                method: Some(AuthMethod::Local),
                ..PrincipalParts::default()
            })),
            _ => Err(AuthError::Unauthenticated),
        }
    }
}

/// Takes every record but a data-access record while `refusing`.
#[derive(Default)]
struct Trail {
    refusing: AtomicBool,
}

impl AuditSink for Trail {
    fn record(&self, _: u64, _: Realm, _: Option<&Principal>, e: AuditEvent) -> Result<Option<AuditTicket>, AuditRefused> {
        if matches!(e, AuditEvent::DataAccess { .. }) && self.refusing.load(Ordering::Relaxed) {
            return Err(AuditRefused);
        }
        Ok(None)
    }
}

/// A session of `u` on `g` over TLS, as a production server hands every
/// connection: `r` reads and writes realm 7 and decrypts `salary`. Its
/// results are held to `ledger` when there is one, and `admin` executes its
/// administrative statements.
fn secured(g: &Arc<Graph>, trail: &Arc<Trail>, ledger: Option<&Arc<ResultLedger>>, admin: Option<Arc<dyn AdminExecutor>>) -> BoltServer {
    let mut snap = PolicySnapshot::new();
    snap.declare_role("r", None).expect("role");
    for (action, resource) in [
        (Action::Read, Resource::Realm(Realm(7))),
        (Action::Write, Resource::Realm(Realm(7))),
        (Action::Decrypt, Resource::Property { realm: Realm(7), ns: Namespace(1), property: "salary".into() }),
    ] {
        snap.grant(Grant::new("r", Effect::Allow, action, resource).expect("grant")).expect("granted");
    }
    let policy = Arc::new(snap);
    let dek = Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)), &SystemKeyRng::new()).expect("key");
    let security = Arc::new(SessionSecurity {
        authenticator: Arc::new(One),
        policy: Arc::new(move || Arc::clone(&policy)),
        clock: Arc::new(|| 1_000_000),
        throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
        audit: Arc::clone(trail) as Arc<dyn AuditSink>,
        bookmarks: Arc::new(BookmarkKey::new(&dek)),
        max_token_lifetime_ms: None,
        default_namespace: Namespace(1),
        admin,
        admin_step_up: false,
        prepare: None,
        keys_unavailable: None,
        limits: None,
        certificate_revoked: None,
    });
    let served = Arc::clone(g);
    let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
        if (r, n) == (Realm(7), Namespace(1)) { Ok(Arc::clone(&served)) } else { Err(ResolveError::NotServed) }
    });
    let mut s = BoltServer::routed(resolver, Arc::clone(g));
    s.set_security(security);
    if let Some(ledger) = ledger {
        s.set_result_ledger(Arc::clone(ledger));
    }
    s.set_peer_addr("10.0.0.7".into());
    s.set_transport(true, false);
    s.feed(&DRIVER_HANDSHAKE).expect("handshake");
    s.feed(&PICK_6_0).expect("pick");
    let r = replies(&s.feed(&msg(HELLO, vec![empty_map()])).expect("hello"));
    assert_eq!(r[0].0, SUCCESS, "HELLO: {r:?}");
    let mut logon = BTreeMap::new();
    for (k, v) in [("scheme", "basic"), ("principal", "u"), ("credentials", "pw")] {
        logon.insert(k.to_string(), Value::Str(v.into()));
    }
    let r = replies(&s.feed(&msg(LOGON, vec![Pack::Value(Value::Map(logon))])).expect("logon"));
    assert_eq!(r[0].0, SUCCESS, "u logs on: {r:?}");
    s
}

/// RUN `q` and pull nothing: its result, if it is answered, stays open.
fn run_only(s: &mut BoltServer, q: &str) -> Vec<(u8, BTreeMap<String, Value>)> {
    replies(&s.feed(&msg(RUN, vec![Pack::Value(Value::Str(q.into())), empty_map(), empty_map()])).expect("run"))
}

/// A result of a few tens of kilobytes, which reads nothing.
const BIG_READ: &str = "UNWIND range(1, 400) AS i RETURN i, 'a row with some text in it' AS s";

/// What [`BIG_READ`] answers, row for row.
fn big_result() -> QueryResult {
    QueryResult {
        columns: vec!["i".into(), "s".into()],
        rows: (1..=400).map(|i| vec![Value::Int(i), Value::Str("a row with some text in it".into())]).collect(),
    }
}

/// A principal whose other connection holds one result unpulled: the next
/// result as large does not fit its allowance. With serialisable autocommit
/// off, the writing statement's writes were published as it ran, and its
/// result is held only once it has run: it is refused as one that wrote,
/// never as one to run again. With it on, its result was charged before its
/// commit: refused, nothing was published, and it is one to run again.
#[test]
fn a_write_whose_result_is_held_once_it_published_is_not_told_to_run_again() {
    let write = "UNWIND range(1, 400) AS i CREATE (:W {i: i}) RETURN i, 'a row with some text in it' AS s";
    for serialisable in [false, true] {
        let (g, _ring) = graph(serialisable);
        let one = result_bytes(&big_result());
        let ledger = ResultLedger::new(one * 3 / 2);
        let trail = Arc::new(Trail::default());
        let mut holder = secured(&g, &trail, Some(&ledger), None);
        let r = run_only(&mut holder, BIG_READ);
        assert_eq!(r[0].0, SUCCESS, "the premise: u holds one result unpulled: {r:?}");
        let mut s = secured(&g, &trail, Some(&ledger), None);
        let (code, said) = failure(&run_over_bolt(&mut s, write));
        let written = count(&g, "MATCH (w:W) RETURN count(w)");
        if serialisable {
            assert_eq!(code, "Neo.TransientError.General.MemoryPoolOutOfMemoryError", "{said}");
            assert_eq!(written, 0, "a serialisable statement whose result was refused published its writes");
        } else {
            assert_eq!(written, 400, "the premise: with serialisable autocommit off, the writes were published");
            not_told_to_run_again(&code, &said, "published");
        }
    }
}

/// `salary` encrypted with `AUDIT READS` on `g`, and an employee whose
/// salary it is.
fn audited(g: &Graph, ring: &KeyRing) {
    let mut cat = ColumnCatalog::default();
    let key = ring.create_column_key(Realm(7), 1).expect("salary's column key");
    cat.columns.insert(
        "salary".to_string(),
        ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: true, state: ColumnPhase::Active },
    );
    g.set_columns(cat).expect("salary encrypted");
    let decrypt = ColumnGrants { decrypt: ["salary".to_string()].into_iter().collect(), search: Default::default() };
    let seed = parse_statement("CREATE (:Emp {name: 'eve', salary: 100})").expect("parses");
    g.with_columns(&decrypt, || run_query(g, &seed, BTreeMap::new())).expect("keys").0.expect("seeded");
}

/// A writing statement that returns an `AUDIT READS` column, the trail
/// refusing its data-access record: not one value leaves, and — its writes
/// committed with serialisable autocommit on, the default, or published as
/// it ran with it off — it is refused as one that wrote, never as the trail's
/// unavailability a driver retries.
#[test]
fn a_write_whose_audited_read_the_trail_refused_is_not_told_to_run_again() {
    for (serialisable, took) in [(true, "committed"), (false, "published")] {
        let (g, ring) = graph(serialisable);
        audited(&g, &ring);
        let trail = Arc::new(Trail::default());
        let mut s = secured(&g, &trail, None, None);
        trail.refusing.store(true, Ordering::Relaxed);
        let r = run_over_bolt(&mut s, "MATCH (p:Emp) CREATE (v:Visit)-[:OF]->(p) RETURN p.salary");
        assert!(r.iter().all(|(tag, _)| *tag != 0x71), "an audited value was streamed off the record: {r:?}");
        let (code, said) = failure(&r);
        assert_eq!(
            count(&g, "MATCH (v:Visit) RETURN count(v)"),
            1,
            "the premise: the statement's write took effect (serialisable autocommit {serialisable})"
        );
        not_told_to_run_again(&code, &said, took);
        assert!(said.contains("audit trail is unavailable"), "the refusal does not say why: {said}");
    }
}

/// An embedding provider that cannot answer now: its circuit is open.
struct Down;

impl Embedder for Down {
    fn embed(&self, _: &[String], _: Option<&str>) -> Result<Embedded, EmbedError> {
        Err(EmbedError::Unavailable("its circuit is open".into()))
    }
}

/// With serialisable autocommit off, a statement that created its documents
/// before the provider failed published them: it is refused as one that
/// wrote. One the provider failed before it wrote anything published
/// nothing, and is still one to run again.
#[test]
fn a_write_whose_embedding_provider_failed_once_it_published_is_not_told_to_run_again() {
    let (g, _ring) = graph(false);
    g.set_embedder("p", Some(Arc::new(Down)));
    let mut s = session(&g);
    let (code, said) =
        failure(&run_over_bolt(&mut s, "UNWIND [1, 2] AS i CREATE (d:Doc {i: i}) SET d.vec = ai.text.embed('text', 'p')"));
    assert!(count(&g, "MATCH (d:Doc) RETURN count(d)") >= 1, "the premise: a document was published: {code}: {said}");
    not_told_to_run_again(&code, &said, "published");

    let mut s = session(&g);
    let (code, said) = failure(&run_over_bolt(&mut s, "CREATE (:Note {vec: ai.text.embed('text', 'p')})"));
    assert_eq!(count(&g, "MATCH (n:Note) RETURN count(n)"), 0, "the premise: nothing was published");
    assert_eq!(code, "Neo.TransientError.General.ProviderUnavailable", "a statement that wrote nothing: {said}");
}

/// With serialisable autocommit off, a statement that wrote, and then read a
/// value whose key had left the ring while its key table stopped answering,
/// published its write: it is refused as one that wrote, never as the keys'
/// unavailability a driver retries. The values it reads are on disk, sealed
/// in blocks a read opens with the realm's key, behind a graph opened afresh
/// so that nothing of them is held above the store.
#[test]
fn a_write_whose_key_could_not_be_had_once_it_published_is_not_told_to_run_again() {
    let (store, ring, table) = sealed_store();
    let writer = Graph::new(store.clone(), Realm(7), Namespace(1));
    statement(&writer, "UNWIND range(1, 20) AS v CREATE (:K {v: v})");
    drop(writer);
    let dir = std::env::temp_dir().join(format!("engram-l1947-keys-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let cache = store.into_paged(&dir, 64 << 10).expect("into paged");
    let g = Arc::new(Graph::new(store, Realm(7), Namespace(1)));
    g.set_serialisable_autocommit(false);
    let mut s = session(&g);
    let (gone, offline) = (Arc::clone(&ring), Arc::clone(&table));
    engram_graph::set_statement_read_race_hook_for_test(Some(Box::new(move |_: &Graph| {
        gone.evict(Realm(7));
        offline.set_offline(true);
    })));
    let r = run_over_bolt(&mut s, "CREATE (:W) WITH 1 AS one MATCH (k:K) RETURN k.v");
    engram_graph::set_statement_read_race_hook_for_test(None);
    table.set_offline(false);
    let (code, said) = failure(&r);
    assert_eq!(count(&g, "MATCH (w:W) RETURN count(w)"), 1, "the premise: the write was published: {code}: {said}");
    assert!(said.contains("keys unavailable"), "the premise: the key could not be had: {code}: {said}");
    not_told_to_run_again(&code, &said, "published");
    // Every handle on the store's segment let go of before its directory is
    // removed: on Windows a file still open cannot be, and the directory was
    // left behind at every run with its segment in it (ledger L-1968). A
    // handle closed a moment late, as an antivirus scan holds one, is waited
    // out briefly.
    drop((s, g, cache));
    let mut left = std::fs::remove_dir_all(&dir);
    for _ in 0..50 {
        if left.is_ok() || !dir.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        left = std::fs::remove_dir_all(&dir);
    }
    assert!(!dir.exists(), "the test's directory was left behind: {left:?}");
}

/// An executor that answers every administrative statement with
/// [`big_result`], counting what it ran.
#[derive(Default)]
struct Lists(AtomicU64);

impl AdminExecutor for Lists {
    fn execute(&self, _: &mut AdminContext<'_>, _: &AdminCmd) -> Result<QueryResult, AdminRefusal> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(big_result())
    }
}

/// An administrative statement's result is charged once its executor ran:
/// held past the principal's allowance, the statement took effect, and is
/// refused as one that did. A listing changed nothing, and is still one to
/// run again.
#[test]
fn an_administrative_statement_whose_result_is_held_once_it_ran_is_not_told_to_run_again() {
    let (g, _ring) = graph(true);
    let ledger = ResultLedger::new(result_bytes(&big_result()) * 3 / 2);
    let trail = Arc::new(Trail::default());
    let lists = Arc::new(Lists::default());
    let admin = || Some(Arc::clone(&lists) as Arc<dyn AdminExecutor>);
    let mut holder = secured(&g, &trail, Some(&ledger), admin());
    let r = run_only(&mut holder, BIG_READ);
    assert_eq!(r[0].0, SUCCESS, "the premise: u holds one result unpulled: {r:?}");

    let mut s = secured(&g, &trail, Some(&ledger), admin());
    let (code, said) = failure(&run_over_bolt(&mut s, "CREATE ROLE auditor"));
    assert_eq!(lists.0.load(Ordering::Relaxed), 1, "the premise: the executor ran the statement: {code}: {said}");
    not_told_to_run_again(&code, &said, "carried out");

    let mut s = secured(&g, &trail, Some(&ledger), admin());
    let (code, said) = failure(&run_over_bolt(&mut s, "SHOW ROLES"));
    assert_eq!(code, "Neo.TransientError.General.MemoryPoolOutOfMemoryError", "a listing: {said}");
}

/// A schema statement writes as it runs, outside any transaction, whatever
/// serialisable autocommit says (ledger L-1950). A constraint's declaration
/// commits before its backfill reads the population, and a backfill that
/// read a value sealed under a property encrypted since the statement began
/// — `email`, encrypted and written again by another session as the build
/// started — was refused as one to run again, the constraint in place: a
/// driver ran it again and was told the constraint already existed. It is
/// refused as one whose schema change was made, never told to run again.
#[test]
fn a_schema_statement_refused_once_its_declaration_was_made_is_not_told_to_run_again() {
    for serialisable in [true, false] {
        let (g, ring) = graph(serialisable);
        statement(&g, "CREATE (:P {name: 'ann', salary: 100, email: 'ann@example.com'})");
        statement(&g, "CREATE (:P {name: 'bob', salary: 200, email: 'bob@example.com'})");
        let mut s = session(&g);
        let mut encrypting = ColumnCatalog::default();
        let key = ring.create_column_key(Realm(7), 1).expect("email's column key");
        encrypting.columns.insert(
            "email".to_string(),
            ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Pending },
        );
        let ran = Arc::new(AtomicBool::new(false));
        let ran2 = Arc::clone(&ran);
        engram_graph::schema::set_constraint_build_hook_for_test(Some(Box::new(move |g: &Graph| {
            ran2.store(true, Ordering::SeqCst);
            g.set_columns(encrypting).expect("email encrypted");
            std::thread::scope(|s| {
                s.spawn(|| statement(g, "MATCH (n:P {name: 'ann'}) SET n.email = 'ann@example.org'")).join().expect("the writer");
            });
        })));
        let r = run_over_bolt(&mut s, "CREATE CONSTRAINT p_salary FOR (n:P) REQUIRE n.salary IS UNIQUE");
        engram_graph::schema::set_constraint_build_hook_for_test(None);
        assert!(ran.load(Ordering::SeqCst), "the fixture: the ENCRYPT did not land in the constraint's build: {r:?}");
        let (code, said) = failure(&r);
        let mut s = session(&g);
        let shown = run_over_bolt(&mut s, "SHOW CONSTRAINTS YIELD name RETURN name");
        assert!(
            shown.iter().any(|(t, _)| *t == 0x71),
            "the premise: the constraint's declaration was made before the statement was refused: {code}: {said}"
        );
        not_told_to_run_again(&code, &said, "schema change was made");
    }
}

/// The names `SHOW CONSTRAINTS` lists on `g`.
fn constraint_names(g: &Graph) -> Vec<String> {
    schema(g, "SHOW CONSTRAINTS YIELD name RETURN name")
        .into_iter()
        .map(|row| match row.as_slice() {
            [Value::Str(name)] => name.clone(),
            other => panic!("a constraint's name: {other:?}"),
        })
        .collect()
}

/// A SCHEMA STATEMENT WHOSE CHANGE WAS UNDONE IS STILL ONE TO RUN AGAIN
/// (ledger L-1950's re-review). A constraint's build that fails once its
/// declaration has committed drops what it declared, its markers with it, so
/// nothing of the statement stands. Answered as one whose schema change was
/// made, a client was told the constraint existed when it did not, and its
/// driver did not run it again, which would have made it. Here the step that
/// declares the constraint built conflicts, at each of its attempts, with
/// another administrator's declaration of a constraint of its own, past its
/// 64 re-runs: the build drops the constraint, and the statement keeps the
/// lost race's code, which a driver retries. SHOW CONSTRAINTS lists no such
/// constraint, and the statement run again makes it.
#[test]
fn a_schema_statement_whose_change_was_undone_is_still_one_to_run_again() {
    for serialisable in [true, false] {
        let (g, _ring) = graph(serialisable);
        statement(&g, "UNWIND range(1, 20) AS v CREATE (:K {v: v})");
        let mut s = session(&g);
        let declared = Arc::new(AtomicU64::new(0));
        let declared2 = Arc::clone(&declared);
        engram_graph::schema::set_constraint_online_hook_for_test(Some(Box::new(move |g: &Graph| {
            let n = declared2.fetch_add(1, Ordering::SeqCst);
            std::thread::scope(|s| {
                s.spawn(|| schema(g, &format!("CREATE CONSTRAINT other_{n} FOR (n:O{n}) REQUIRE n.v IS UNIQUE")))
                    .join()
                    .expect("the other administrator");
            });
        })));
        let (r, trace) =
            engram_observe::with_trace(|| run_over_bolt(&mut s, "CREATE CONSTRAINT k_v FOR (n:K) REQUIRE n.v IS UNIQUE"));
        engram_graph::schema::set_constraint_online_hook_for_test(None);
        let counted = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
        let (code, said) = failure(&r);
        assert!(
            counted("graph.constraint ddl re-run on conflict") >= 64,
            "the fixture: the build's last step did not conflict past its re-runs ({} declarations beside it): \
             {code}: {said}",
            declared.load(Ordering::SeqCst)
        );
        assert_eq!(counted("graph.constraint builds failed"), 1, "the premise: the build failed: {code}: {said}");
        assert!(
            !constraint_names(&g).contains(&"k_v".to_string()),
            "the premise: the build that failed dropped the constraint it declared: {code}: {said}"
        );
        assert_eq!(
            code, "Neo.TransientError.Transaction.Outdated",
            "a schema statement whose declaration its failed build dropped again was told its change was made, and \
             not to run again, though nothing of it stands (serialisable autocommit {serialisable}): {said}"
        );
        assert!(!said.contains("schema change was made"), "the refusal says the change was made: {said}");
        // Run again, as a driver does, it makes the constraint.
        let mut s = session(&g);
        let r = run_over_bolt(&mut s, "CREATE CONSTRAINT k_v FOR (n:K) REQUIRE n.v IS UNIQUE");
        assert!(r.iter().all(|(t, _)| *t == SUCCESS), "the statement run again was not answered: {r:?}");
        assert!(constraint_names(&g).contains(&"k_v".to_string()), "the statement run again made no constraint");
    }
}

/// The other side of the rule above: a build whose drop could not be made
/// leaves the constraint standing, BUILDING — enforced, and resumed at the
/// next start — and the statement is told its schema change was made. Here
/// the realm's key leaves the ring, and its key table stops answering, once
/// the declaration has committed: the build reads the label's rows across
/// the refusal, and so does its drop, which read the constraint's row as
/// absent, deleted nothing, and said it had dropped it. A drop across a
/// refused read is refused, so the constraint is counted as left to the next
/// start, and listed.
#[test]
fn a_schema_statement_whose_failed_build_could_not_drop_its_constraint_is_told_the_change_was_made() {
    for serialisable in [true, false] {
        let (store, ring, table) = sealed_store();
        let writer = Graph::new(store.clone(), Realm(7), Namespace(1));
        statement(&writer, "UNWIND range(1, 20) AS v CREATE (:K {v: v})");
        drop(writer);
        let dir = std::env::temp_dir().join(format!("engram-l1950-undone-{}-{serialisable}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let _cache = store.into_paged(&dir, 64 << 10).expect("into paged");
        let g = Arc::new(Graph::new(store, Realm(7), Namespace(1)));
        g.set_serialisable_autocommit(serialisable);
        // A constraint made first, so the graph holds the keyed digest its
        // constraints are named by: the build below fails reading its rows,
        // not as it names the constraint.
        schema(&g, "CREATE CONSTRAINT q_v FOR (n:Q) REQUIRE n.v IS UNIQUE");
        let mut s = session(&g);
        let ran = Arc::new(AtomicBool::new(false));
        let (ran2, gone, offline) = (Arc::clone(&ran), Arc::clone(&ring), Arc::clone(&table));
        engram_graph::schema::set_constraint_build_hook_for_test(Some(Box::new(move |_: &Graph| {
            ran2.store(true, Ordering::SeqCst);
            gone.evict(Realm(7));
            offline.set_offline(true);
        })));
        let (r, trace) =
            engram_observe::with_trace(|| run_over_bolt(&mut s, "CREATE CONSTRAINT k_v FOR (n:K) REQUIRE n.v IS UNIQUE"));
        engram_graph::schema::set_constraint_build_hook_for_test(None);
        table.set_offline(false);
        assert!(ran.load(Ordering::SeqCst), "the fixture: the key did not go in the constraint's build: {r:?}");
        let counted = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
        let (code, said) = failure(&r);
        assert!(said.contains("keys unavailable"), "the premise: the build's key could not be had: {code}: {said}");
        assert_eq!(counted("graph.constraint builds failed"), 1, "the premise: the build failed: {code}: {said}");
        assert_eq!(
            counted("graph.constraint failed builds left to the next boot"),
            1,
            "a failed build's drop across a refused read said it dropped a constraint it left standing: {code}: {said}"
        );
        let names = constraint_names(&g);
        assert!(names.contains(&"q_v".to_string()), "the control: the constraint made first is listed: {names:?}");
        assert!(names.contains(&"k_v".to_string()), "the constraint left building is not listed: {names:?}");
        not_told_to_run_again(&code, &said, "schema change was made");
        drop((s, g));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// ── Stopped for memory (ledger L-2056) ──────────────────────────────────────

/// One test at a time: the memory ceiling, which gives each statement its
/// meter, is the process's.
static GOVERNED: Mutex<()> = Mutex::new(());

/// Stop the statement at its first read, as the server's memory reclaim
/// stops the largest holder past its high-water mark: whether a stop took
/// it.
fn stop_at_the_first_read() -> Arc<AtomicBool> {
    let stopped = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&stopped);
    engram_graph::set_statement_read_race_hook_for_test(Some(Box::new(move |_: &Graph| {
        if let Some(id) = engram_graph::stmt_memory::current_holder_id() {
            if engram_graph::stmt_memory::stop(id).is_some() {
                seen.store(true, Ordering::SeqCst);
            }
        }
    })));
    stopped
}

/// A WRITE STOPPED FOR MEMORY BEFORE ITS COMMIT IS TOLD TO RETRY. Under
/// serialisable autocommit its writes are buffered: stopped while it runs,
/// nothing of it commits, it is answered as one to run again, naming what
/// it held, and run again it writes once.
#[test]
fn a_write_stopped_for_memory_before_its_commit_is_told_to_retry() {
    let _governed = GOVERNED.lock().unwrap_or_else(|e| e.into_inner());
    let (g, _ring) = graph(true);
    statement(&g, "CREATE (:P {name: 'ann', salary: 100})");
    let was = engram_graph::interp::MEMORY_MAX_MB.swap(1000, Ordering::SeqCst);
    let mut s = session(&g);
    let stopped = stop_at_the_first_read();
    let r = run_over_bolt(&mut s, PAY);
    engram_graph::set_statement_read_race_hook_for_test(None);
    let reset = replies(&s.feed(&msg(0x0F, vec![])).expect("reset"));
    assert_eq!(reset.first().map(|r| r.0), Some(SUCCESS), "the reset after the failure: {reset:?}");
    let again = run_over_bolt(&mut s, PAY);
    engram_graph::interp::MEMORY_MAX_MB.store(was, Ordering::SeqCst);
    assert!(stopped.load(Ordering::SeqCst), "the fixture: the statement was stopped at its first read: {r:?}");
    let Some((_, failed)) = r.iter().find(|(t, _)| *t == FAILURE) else {
        panic!("a statement stopped for memory was answered: {r:?}");
    };
    assert_eq!(text(failed, "code"), "Neo.TransientError.General.MemoryPoolOutOfMemoryError");
    assert!(
        text(failed, "message").contains("stopped to relieve the server's memory"),
        "the answer does not say why: {failed:?}"
    );
    assert!(
        again.iter().filter(|(t, _)| *t == SUCCESS).count() == 2,
        "the retry was not answered: {again:?}"
    );
    assert_eq!(paid(&g), 1, "the stopped write committed, or its retry wrote other than once");
}

/// Stop the statement at its first read once it runs again on a conflict
/// (`AUTOCOMMIT_RERUNS` past `reruns`), setting `stopped` when a stop took
/// it; at a read before that, the hook is armed again for the next.
fn stop_once_run_again(reruns: u64, stopped: Arc<AtomicBool>) {
    engram_graph::set_statement_read_race_hook_for_test(Some(Box::new(move |_: &Graph| {
        if engram_bolt::counters::AUTOCOMMIT_RERUNS.load(Ordering::SeqCst) == reruns {
            stop_once_run_again(reruns, stopped);
            return;
        }
        if let Some(id) = engram_graph::stmt_memory::current_holder_id() {
            if engram_graph::stmt_memory::stop(id).is_some() {
                stopped.store(true, Ordering::SeqCst);
            }
        }
    })));
}

/// A WRITE STOPPED DURING A CONFLICT RE-RUN IS ROLLED BACK (memory-pressure
/// design 2, rule 3e). A serialisable autocommit write whose commit lost a
/// conflict runs again, each run under a meter of its own that a stop can
/// take until the run ends, and its write is handed to a commit only once
/// its run has ended unstopped. At the first run's first read another
/// session writes `ann`'s salary, which the run read, so its commit
/// conflicts; at the re-run's first read the server's memory reclaim stops
/// it. Nothing of either run commits, it is told to retry, and run again it
/// writes once. A stop that took the first run would leave nothing to run
/// again: the fixture checks that it ran again.
#[test]
fn a_write_stopped_during_a_conflict_rerun_is_rolled_back() {
    let _governed = GOVERNED.lock().unwrap_or_else(|e| e.into_inner());
    let (g, _ring) = graph(true);
    statement(&g, "CREATE (:P {name: 'ann', salary: 100})");
    let was = engram_graph::interp::MEMORY_MAX_MB.swap(1000, Ordering::SeqCst);
    let mut s = session(&g);
    let reruns = engram_bolt::counters::AUTOCOMMIT_RERUNS.load(Ordering::SeqCst);
    let stopped = Arc::new(AtomicBool::new(false));
    let armed = Arc::clone(&stopped);
    engram_graph::set_statement_read_race_hook_for_test(Some(Box::new(move |g: &Graph| {
        std::thread::scope(|s| {
            s.spawn(|| statement(g, "MATCH (n:P {name: 'ann'}) SET n.salary = 200")).join().expect("the writer");
        });
        stop_once_run_again(reruns, armed);
    })));
    let r = run_over_bolt(&mut s, PAY);
    engram_graph::set_statement_read_race_hook_for_test(None);
    let ran_again = engram_bolt::counters::AUTOCOMMIT_RERUNS.load(Ordering::SeqCst) > reruns;
    let paid_after_the_stop = paid(&g);
    let reset = replies(&s.feed(&msg(0x0F, vec![])).expect("reset"));
    let again = run_over_bolt(&mut s, PAY);
    engram_graph::interp::MEMORY_MAX_MB.store(was, Ordering::SeqCst);
    assert!(ran_again, "the fixture: the other session's write did not have the statement run again: {r:?}");
    assert!(stopped.load(Ordering::SeqCst), "a statement running again on a conflict could not be stopped: {r:?}");
    let (code, said) = failure(&r);
    assert_eq!(code, "Neo.TransientError.General.MemoryPoolOutOfMemoryError", "{said}");
    assert!(said.contains("stopped to relieve the server's memory"), "the answer does not say why: {said}");
    assert_eq!(paid_after_the_stop, 0, "a statement stopped on its re-run committed its write");
    assert_eq!(
        count(&g, "MATCH (n:P {name: 'ann'}) WHERE n.salary = 200 RETURN count(n)"),
        1,
        "the other session's write does not stand"
    );
    assert_eq!(reset.first().map(|r| r.0), Some(SUCCESS), "the reset after the failure: {reset:?}");
    assert!(
        again.iter().filter(|(t, _)| *t == SUCCESS).count() == 2,
        "the retry was not answered: {again:?}"
    );
    assert_eq!(paid(&g), 1, "the retry wrote other than once");
}

/// A STATEMENT THAT PUBLISHED AS IT RAN IS NEVER THE ONE STOPPED. With
/// serialisable autocommit off, as `--bulk-ingest` sets it, a statement
/// that may write publishes each write as it runs, through a funnel with
/// no refusal once the store is asked: no stop takes it, from its start,
/// and it is answered with its writes standing. It is still held to its
/// share of the statement pool, on its own thread.
#[test]
fn a_statement_that_published_as_it_ran_is_never_the_one_stopped() {
    let _governed = GOVERNED.lock().unwrap_or_else(|e| e.into_inner());
    let (g, _ring) = graph(false);
    statement(&g, "CREATE (:P {name: 'ann', salary: 100})");
    let was = engram_graph::interp::MEMORY_MAX_MB.swap(1000, Ordering::SeqCst);
    let mut s = session(&g);
    let stopped = stop_at_the_first_read();
    let r = run_over_bolt(&mut s, PAY);
    engram_graph::set_statement_read_race_hook_for_test(None);
    engram_graph::interp::MEMORY_MAX_MB.store(was, Ordering::SeqCst);
    assert!(!stopped.load(Ordering::SeqCst), "a statement that publishes as it runs was stopped");
    assert!(r.iter().all(|(t, _)| *t != FAILURE), "it was refused: {r:?}");
    assert_eq!(paid(&g), 1);
}

/// The held result of `realm`'s session, as the server's memory reclaim
/// weighs it: its id, its bytes, and whether a stop may drop it.
fn held_result(realm: u32) -> Option<engram_graph::stmt_memory::HolderLook> {
    engram_graph::stmt_memory::holders()
        .into_iter()
        .find(|h| h.kind == engram_graph::stmt_memory::HolderKind::Result && h.realm == realm)
}

/// A HELD READ RESULT DROPPED FOR MEMORY ANSWERS ITS NEXT PULL WITH WHAT IT
/// HELD (ledger L-2056). A result its client has not pulled is held in the
/// server's memory, counted against it, and droppable: the reclaim drops
/// it, its rows go at once, and the PULL that comes for them is answered
/// with a named, retryable error. A result whose statement's write took
/// effect is never dropped: its writes stand, and its answer is not
/// withheld.
#[test]
fn a_held_read_result_dropped_for_memory_answers_its_next_pull_with_what_it_held() {
    let _governed = GOVERNED.lock().unwrap_or_else(|e| e.into_inner());
    let was = engram_graph::interp::MEMORY_MAX_MB.swap(1000, Ordering::SeqCst);
    // A realm of its own: the holders are the process's.
    let g = Arc::new(Graph::new(Store::new(), Realm(41), Namespace(1)));
    let mut s = session(&g);
    let run = msg(RUN, vec![Pack::Value(Value::Str("UNWIND range(1, 5000) AS i RETURN i".into())), empty_map(), empty_map()]);
    let opened = replies(&s.feed(&run).expect("run"));
    assert_eq!(opened.first().map(|r| r.0), Some(SUCCESS), "the RUN: {opened:?}");
    let held = held_result(41).expect("the unpulled result is held, and counted");
    assert!(held.held > 0 && held.stoppable, "the fixture: a read result held for its client is droppable: {held:?}");
    assert!(engram_graph::stmt_memory::stop(held.id).is_some(), "the result was not dropped");
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    let pulled = replies(&s.feed(&msg(PULL, vec![Pack::Value(Value::Map(pull))])).expect("pull"));
    let reset = replies(&s.feed(&msg(0x0F, vec![])).expect("reset"));
    // A write's result: never dropped.
    let g2 = Arc::new(Graph::new(Store::new(), Realm(42), Namespace(1)));
    let mut s2 = session(&g2);
    let run = msg(RUN, vec![Pack::Value(Value::Str("CREATE (n:W {k: 1}) RETURN n.k".into())), empty_map(), empty_map()]);
    let wrote = replies(&s2.feed(&run).expect("run"));
    let written = held_result(42);
    engram_graph::interp::MEMORY_MAX_MB.store(was, Ordering::SeqCst);
    let Some((_, failed)) = pulled.iter().find(|(t, _)| *t == FAILURE) else {
        panic!("a PULL of a result dropped for memory was answered: {pulled:?}");
    };
    assert_eq!(text(failed, "code"), "Neo.TransientError.General.MemoryPoolOutOfMemoryError");
    assert!(text(failed, "message").contains("stopped to relieve the server's memory"), "{failed:?}");
    // What it held, in MB rounded up: never nothing, for rows it held.
    let held_mb = held.held.div_ceil(1024 * 1024);
    assert!(held_mb > 0, "the fixture: the result held something");
    assert!(
        text(failed, "message").contains(&format!("it held {held_mb} MB")),
        "the answer does not say what the result held ({held_mb} MB): {failed:?}"
    );
    assert_eq!(reset.first().map(|r| r.0), Some(SUCCESS), "the session is not usable after: {reset:?}");
    assert_eq!(wrote.first().map(|r| r.0), Some(SUCCESS), "the write's RUN: {wrote:?}");
    let written = written.expect("the write's result is held, and counted");
    assert!(!written.stoppable, "a result whose statement took effect is droppable");
    assert!(engram_graph::stmt_memory::stop(written.id).is_none(), "a result whose statement took effect was dropped");
}

const BEGIN: u8 = 0x11;
const COMMIT: u8 = 0x12;

/// Open an explicit transaction on `s`, and RUN `q` in it with nothing
/// pulled: the replies to both.
fn begin_and_run(s: &mut BoltServer, q: &str) -> Vec<(u8, BTreeMap<String, Value>)> {
    let mut bytes = msg(BEGIN, vec![empty_map()]);
    bytes.extend(msg(RUN, vec![Pack::Value(Value::Str(q.into())), empty_map(), empty_map()]));
    replies(&s.feed(&bytes).expect("begin+run"))
}

/// A RESULT READ AFTER ITS TRANSACTION COMMITTED ITS WRITE IS NEVER DROPPED
/// FOR MEMORY (ledger L-2056's review). Inside an explicit transaction a
/// write's result is held droppable, its write buffered and nothing of it
/// taken effect; a COMMIT that publishes the write takes it out of the
/// reclaim's reach, so a client that reads it after the COMMIT is answered
/// with it, never told to run again a transaction whose writes stand.
#[test]
fn a_result_read_after_its_transaction_committed_its_write_is_never_dropped_for_memory() {
    let _governed = GOVERNED.lock().unwrap_or_else(|e| e.into_inner());
    let was = engram_graph::interp::MEMORY_MAX_MB.swap(1000, Ordering::SeqCst);
    // A realm of its own: the holders are the process's.
    let g = Arc::new(Graph::new(Store::new(), Realm(43), Namespace(1)));
    let mut s = session(&g);
    let opened = begin_and_run(&mut s, "CREATE (n:W {k: 1}) RETURN n.k");
    let before = held_result(43);
    let committed = replies(&s.feed(&msg(COMMIT, vec![])).expect("commit"));
    let after = held_result(43);
    let dropped = after.is_some_and(|h| engram_graph::stmt_memory::stop(h.id).is_some());
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    let pulled = replies(&s.feed(&msg(PULL, vec![Pack::Value(Value::Map(pull))])).expect("pull"));
    engram_graph::interp::MEMORY_MAX_MB.store(was, Ordering::SeqCst);
    assert!(opened.iter().all(|(t, _)| *t == SUCCESS), "the BEGIN and the RUN: {opened:?}");
    assert!(before.is_some_and(|h| h.stoppable), "the fixture: inside the transaction the result is droppable: {before:?}");
    assert_eq!(committed.first().map(|r| r.0), Some(SUCCESS), "the COMMIT: {committed:?}");
    let after = after.expect("the result is still held, and counted, after the COMMIT");
    assert!(!after.stoppable, "a result whose transaction committed its write is droppable: {after:?}");
    assert!(!dropped, "a result whose transaction committed its write was dropped");
    assert!(pulled.iter().all(|(t, _)| *t != FAILURE), "the PULL after the COMMIT was refused: {pulled:?}");
    assert_eq!(count(&g, "MATCH (n:W) RETURN count(n)"), 1, "the write did not stand, once");
}

/// A TRANSACTION WHOSE UNREAD RESULT WAS DROPPED FOR MEMORY COMMITS NOTHING,
/// AND IS TOLD TO RUN AGAIN: its result's next read would be told to run the
/// statement again, so what it wrote must not stand. Its COMMIT is refused
/// with the transient code, naming what the result held, and the write is
/// not published.
#[test]
fn a_transaction_whose_unread_result_was_dropped_for_memory_commits_nothing_and_is_told_to_retry() {
    let _governed = GOVERNED.lock().unwrap_or_else(|e| e.into_inner());
    let was = engram_graph::interp::MEMORY_MAX_MB.swap(1000, Ordering::SeqCst);
    let g = Arc::new(Graph::new(Store::new(), Realm(44), Namespace(1)));
    let mut s = session(&g);
    let opened = begin_and_run(&mut s, "UNWIND range(1, 5000) AS i CREATE (n:W {k: i}) RETURN n.k");
    let held = held_result(44);
    let dropped = held.and_then(|h| engram_graph::stmt_memory::stop(h.id));
    let committed = replies(&s.feed(&msg(COMMIT, vec![])).expect("commit"));
    engram_graph::interp::MEMORY_MAX_MB.store(was, Ordering::SeqCst);
    assert!(opened.iter().all(|(t, _)| *t == SUCCESS), "the BEGIN and the RUN: {opened:?}");
    let held = dropped.expect("the fixture: the unread result of the open transaction was dropped");
    let (code, said) = failure(&committed);
    assert_eq!(code, "Neo.TransientError.General.MemoryPoolOutOfMemoryError", "{said}");
    let held_mb = held.div_ceil(1024 * 1024);
    assert!(
        said.contains("dropped to relieve the server's memory") && said.contains(&format!("it held {held_mb} MB")),
        "the refusal does not say why, or what the result held ({held_mb} MB): {said}"
    );
    assert_eq!(count(&g, "MATCH (n:W) RETURN count(n)"), 0, "a transaction whose result was dropped committed");
}

/// `u`, password `pw`: a principal of the realm it names, reading it.
struct ReaderOf(u32);

impl Authenticator for ReaderOf {
    fn accepts(&self, c: &Credentials<'_>) -> bool {
        matches!(c, Credentials::Basic { .. })
    }
    fn authenticate(&self, c: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
        match *c {
            Credentials::Basic { principal: "u", password: "pw" } => Ok(Principal::new(PrincipalParts {
                subject: "u".into(),
                issuer: "local".into(),
                realms: [Realm(self.0)].into_iter().collect(),
                roles: ["r".to_string()].into_iter().collect(),
                authenticated_at_ms: now_ms,
                method: Some(AuthMethod::Local),
                ..PrincipalParts::default()
            })),
            _ => Err(AuthError::Unauthenticated),
        }
    }
}

/// A session of `u` reading `g`'s realm, logged on at 1,000,000 ms, its
/// results held to `ledger`.
fn reader(g: &Arc<Graph>, ledger: &Arc<ResultLedger>) -> BoltServer {
    let realm = g.realm();
    let mut snap = PolicySnapshot::new();
    snap.declare_role("r", None).expect("role");
    snap.grant(Grant::new("r", Effect::Allow, Action::Read, Resource::Realm(realm)).expect("grant")).expect("granted");
    let policy = Arc::new(snap);
    let dek = Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)), &SystemKeyRng::new()).expect("key");
    let security = Arc::new(SessionSecurity {
        authenticator: Arc::new(ReaderOf(realm.0)),
        policy: Arc::new(move || Arc::clone(&policy)),
        clock: Arc::new(|| 1_000_000),
        throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
        audit: Arc::new(Trail::default()) as Arc<dyn AuditSink>,
        bookmarks: Arc::new(BookmarkKey::new(&dek)),
        max_token_lifetime_ms: None,
        default_namespace: Namespace(1),
        admin: None,
        admin_step_up: false,
        prepare: None,
        keys_unavailable: None,
        limits: None,
        certificate_revoked: None,
    });
    let served = Arc::clone(g);
    let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
        if (r, n) == (served.realm(), Namespace(1)) { Ok(Arc::clone(&served)) } else { Err(ResolveError::NotServed) }
    });
    let mut s = BoltServer::routed(resolver, Arc::clone(g));
    s.set_security(security);
    s.set_result_ledger(Arc::clone(ledger));
    s.set_peer_addr("10.0.0.7".into());
    s.set_transport(true, false);
    s.feed(&DRIVER_HANDSHAKE).expect("handshake");
    s.feed(&PICK_6_0).expect("pick");
    let r = replies(&s.feed(&msg(HELLO, vec![empty_map()])).expect("hello"));
    assert_eq!(r[0].0, SUCCESS, "HELLO: {r:?}");
    let mut logon = BTreeMap::new();
    for (k, v) in [("scheme", "basic"), ("principal", "u"), ("credentials", "pw")] {
        logon.insert(k.to_string(), Value::Str(v.into()));
    }
    let r = replies(&s.feed(&msg(LOGON, vec![Pack::Value(Value::Map(logon))])).expect("logon"));
    assert_eq!(r[0].0, SUCCESS, "u logs on: {r:?}");
    s
}

/// What `realm`'s holders hold together, of every kind.
fn held_in(realm: u32) -> u64 {
    engram_graph::stmt_memory::holders().iter().filter(|h| h.realm == realm).map(|h| h.held).sum()
}

/// A RESULT THE LEDGER'S SWEEP RELEASED COUNTS NOTHING, NO STOP TAKES IT,
/// AND ITS NEXT READ IS TOLD WHY (ledger L-2056's review). The sweep
/// releases what a session whose sessions were revoked left unpulled, and
/// gave back its principal's allowance, but not its charge against the
/// server's memory: that stayed in the pool, the realm's sum and the
/// holders the reclaim chooses from until the client's next message. A
/// stop could then "drop" it, counted and said as relieving memory nothing
/// freed, and its next read was told to run the statement again for memory
/// in place of the session's own refusal. So too when the reclaim dropped
/// the result before the sweep released it: the read is told what ended
/// the session, not a memory error.
#[test]
fn a_result_the_ledgers_sweep_released_counts_nothing_and_its_next_read_is_told_why() {
    let _governed = GOVERNED.lock().unwrap_or_else(|e| e.into_inner());
    let was = engram_graph::interp::MEMORY_MAX_MB.swap(1000, Ordering::SeqCst);
    let mut revoked = PolicySnapshot::new();
    revoked.revoke_sessions("local", "u", 1_000_001);
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    let pull = msg(PULL, vec![Pack::Value(Value::Map(pull))]);

    // Released by the sweep alone.
    let g = Arc::new(Graph::new(Store::new(), Realm(45), Namespace(1)));
    let ledger = ResultLedger::new(0);
    let mut s = reader(&g, &ledger);
    let opened = run_only(&mut s, BIG_READ);
    let before = held_result(45);
    let swept = ledger.sweep(&revoked, 1_000_001);
    let after = held_result(45);
    let stopped = after.and_then(|h| engram_graph::stmt_memory::stop(h.id));
    let pulled = replies(&s.feed(&pull).expect("pull"));

    // Dropped for memory first, then released by the sweep.
    let g2 = Arc::new(Graph::new(Store::new(), Realm(46), Namespace(1)));
    let ledger2 = ResultLedger::new(0);
    let mut s2 = reader(&g2, &ledger2);
    let opened2 = run_only(&mut s2, BIG_READ);
    let dropped = held_result(46).and_then(|h| engram_graph::stmt_memory::stop(h.id));
    let swept2 = ledger2.sweep(&revoked, 1_000_001);
    let pulled2 = replies(&s2.feed(&pull).expect("pull"));
    engram_graph::interp::MEMORY_MAX_MB.store(was, Ordering::SeqCst);

    assert_eq!(opened.first().map(|r| r.0), Some(SUCCESS), "the RUN: {opened:?}");
    assert!(before.is_some_and(|h| h.held > 0), "the fixture: the unpulled result is counted: {before:?}");
    assert_eq!(swept, 1, "the fixture: the sweep did not release the revoked session's result");
    assert!(
        after.is_none_or(|h| h.held == 0 && !h.stoppable),
        "a result the sweep released is still counted, or still a stop's to take: {after:?}"
    );
    assert_eq!(held_in(45), 0, "the realm still counts what the sweep released");
    assert!(stopped.is_none(), "a stop took a result the sweep had released, for memory nothing freed");
    let (code, said) = failure(&pulled);
    assert_eq!(code, "Neo.ClientError.Security.Unauthorized", "{said}");

    assert_eq!(opened2.first().map(|r| r.0), Some(SUCCESS), "the RUN: {opened2:?}");
    assert!(dropped.is_some(), "the fixture: the reclaim did not drop the result");
    assert_eq!(swept2, 1, "the fixture: the sweep did not release the revoked session's dropped result");
    let (code, said) = failure(&pulled2);
    assert_eq!(
        code, "Neo.ClientError.Security.Unauthorized",
        "a revoked session's dropped result was answered as one to run again for memory: {said}"
    );
}

/// AN EXPLICIT TRANSACTION IDLE BETWEEN ITS STATEMENTS IS COUNTED, A STOP
/// ROLLS IT BACK AT ONCE, AND ITS NEXT MESSAGE IS TOLD SO (ledger L-2056's
/// review). Its buffered writes and read set were counted by no figure
/// between its statements, and never chosen to be stopped: a session that
/// wrote gigabytes in a transaction and sent nothing more held them until
/// its timeout. It is a holder of its own, counted at what it holds once a
/// statement of it ends; the reclaim's stop rolls it back while it is idle,
/// what it held going with the stop; its session's next statement is
/// refused as one to run again, nothing it wrote took effect, and after a
/// RESET the session's next transaction commits as any does.
#[test]
fn an_idle_transaction_is_counted_and_a_stop_rolls_it_back_and_its_next_message_is_told_so() {
    let _governed = GOVERNED.lock().unwrap_or_else(|e| e.into_inner());
    let was = engram_graph::interp::MEMORY_MAX_MB.swap(1000, Ordering::SeqCst);
    let g = Arc::new(Graph::new(Store::new(), Realm(47), Namespace(1)));
    let mut s = session(&g);
    let opened = replies(&s.feed(&msg(BEGIN, vec![empty_map()])).expect("begin"));
    let wrote = run_over_bolt(&mut s, "UNWIND range(1, 2000) AS i CREATE (:W {k: i, s: 'a row with some text in it'})");
    let held = held_in(47);
    let victim = engram_graph::stmt_memory::holders()
        .into_iter()
        .filter(|h| h.realm == 47 && h.stoppable)
        .max_by_key(|h| h.held);
    let stopped = victim.and_then(|h| engram_graph::stmt_memory::stop(h.id));
    let after = held_in(47);
    let next = run_over_bolt(&mut s, "MATCH (w:W) RETURN count(w)");
    let reset = replies(&s.feed(&msg(0x0F, vec![])).expect("reset"));
    let committed_before = count(&g, "MATCH (w:W) RETURN count(w)");
    let mut again = replies(&s.feed(&msg(BEGIN, vec![empty_map()])).expect("begin"));
    again.extend(run_over_bolt(&mut s, "CREATE (:W {k: 0})"));
    again.extend(replies(&s.feed(&msg(COMMIT, vec![])).expect("commit")));
    engram_graph::interp::MEMORY_MAX_MB.store(was, Ordering::SeqCst);
    assert_eq!(opened.first().map(|r| r.0), Some(SUCCESS), "the BEGIN: {opened:?}");
    assert!(wrote.iter().all(|(t, _)| *t == SUCCESS), "the write in the transaction: {wrote:?}");
    assert!(
        held > 2000 * 26,
        "an open transaction holding 2,000 buffered nodes is counted at {held} bytes between its statements"
    );
    let stopped = stopped.expect("no stop took the idle transaction, the realm's largest holder");
    assert!(stopped > 0, "the stop took a holder that held nothing");
    assert_eq!(after, 0, "what the transaction held outlived the stop that rolled it back");
    let (code, said) = failure(&next);
    assert_eq!(code, "Neo.TransientError.General.MemoryPoolOutOfMemoryError", "{said}");
    assert!(
        said.contains("rolled back to relieve the server's memory") && said.contains("nothing it wrote took effect"),
        "the refusal does not say why: {said}"
    );
    assert_eq!(reset.first().map(|r| r.0), Some(SUCCESS), "the RESET: {reset:?}");
    assert_eq!(committed_before, 0, "a transaction rolled back for memory committed its writes");
    assert!(again.iter().all(|(t, _)| *t == SUCCESS), "the session's next transaction: {again:?}");
    assert_eq!(count(&g, "MATCH (w:W) RETURN count(w)"), 1, "the next transaction's write did not stand, once");
}

/// What one candidate row of a range build reserves at its peak: its entry
/// twice, its body and a short key on the heap once (the book's 144 bytes).
const BUILD_BYTES_PER_ROW: usize = 144;

/// A TRANSACTION ROLLED BACK FOR MEMORY LETS GO OF ITS SNAPSHOT VIEW WITH IT,
/// AND ITS TENANT'S SHARE IS BACK (ledger L-2071 and its re-review). An
/// explicit transaction that has written nothing reads its snapshot, and once
/// its graph has moved past that snapshot it reads a view of it, which counts
/// against its tenant's share: the index the view builds for a seek its graph
/// cannot answer at the snapshot is charged to the share for as long as the
/// view is held. The reclaim's stop took the transaction from its slot and
/// rolled it back, but the view was let go of only at its session's next
/// message, which an idle client may never send. Stopped while idle, the
/// transaction holds no view from its stop on, and what its view's index took
/// of its graph's share is given back, before its session's next message.
#[test]
fn a_transaction_rolled_back_for_memory_lets_go_of_its_snapshot_view_before_its_next_message() {
    let _governed = GOVERNED.lock().unwrap_or_else(|e| e.into_inner());
    let was = engram_graph::interp::MEMORY_MAX_MB.swap(1000, Ordering::SeqCst);
    let g = Arc::new(Graph::new(Store::new(), Realm(49), Namespace(1)));
    let _ = schema(&g, "CREATE INDEX v_k FOR (n:V) ON (n.k)");
    // Enough members that a seek of them builds the declared index rather
    // than scan them.
    let _ = statement(&g, "UNWIND range(1, 5000) AS i CREATE (:V {k: i})");
    // A share whose view's part holds `:V`'s build twice: what a view builds
    // is charged to it.
    g.set_derived_index_budget(2 * 5000 * BUILD_BYTES_PER_ROW * engram_graph::SNAPSHOT_VIEWS_MAX);
    let mut s = session(&g);
    let opened = replies(&s.feed(&msg(BEGIN, vec![empty_map()])).expect("begin"));
    // Another session's write moves the graph past the transaction's
    // snapshot: the transaction's read reads a view of it, and its seek builds
    // the view an index of its own, the graph having built none.
    let _ = statement(&g, "CREATE (:V {k: 0})");
    let read = run_over_bolt(&mut s, "MATCH (v:V {k: 5}) RETURN v.k");
    let views = g.snapshot_views_held();
    let charged = g.snapshot_views_index_bytes();
    let victim = engram_graph::stmt_memory::holders().into_iter().find(|h| {
        h.realm == 49 && h.stoppable && h.kind == engram_graph::stmt_memory::HolderKind::Transaction
    });
    let stopped = victim.and_then(|h| engram_graph::stmt_memory::stop(h.id));
    let after = g.snapshot_views_held();
    let charged_after = g.snapshot_views_index_bytes();
    let next = run_over_bolt(&mut s, "MATCH (v:V) RETURN count(v)");
    engram_graph::interp::MEMORY_MAX_MB.store(was, Ordering::SeqCst);
    assert_eq!(opened.first().map(|r| r.0), Some(SUCCESS), "the BEGIN: {opened:?}");
    assert!(read.iter().all(|(t, _)| *t != FAILURE), "the read at the snapshot: {read:?}");
    assert!(views >= 1, "the fixture: the transaction's read held no view of its snapshot");
    assert!(charged > 0, "the fixture: the transaction's view built no index charged to its graph's share");
    assert!(stopped.is_some(), "no stop took the idle transaction");
    assert_eq!(
        charged_after, 0,
        "a transaction rolled back for memory still took {charged_after} bytes of its tenant's share with its view's \
         index before its session's next message"
    );
    assert_eq!(
        after,
        views - 1,
        "a transaction rolled back for memory still held its view of its snapshot before its session's next message"
    );
    let (code, said) = failure(&next);
    assert_eq!(code, "Neo.TransientError.General.MemoryPoolOutOfMemoryError", "{said}");
}

/// An in-process session that takes a result the ledger's sweep released is
/// told why, by the status a PULL of it is answered with (ledger L-2078):
/// the library answered "a statement succeeded and left no result", a
/// protocol error, for a revoked session's or an expired credential's
/// result. A result the sweep left is taken whole, as before.
#[test]
fn a_result_the_sweep_released_is_taken_in_process_as_its_reason() {
    let _governed = GOVERNED.lock().unwrap_or_else(|e| e.into_inner());
    let was = engram_graph::interp::MEMORY_MAX_MB.swap(1000, Ordering::SeqCst);
    let mut revoked = PolicySnapshot::new();
    revoked.revoke_sessions("local", "u", 1_000_001);

    // Released by the sweep.
    let g = Arc::new(Graph::new(Store::new(), Realm(47), Namespace(1)));
    let ledger = ResultLedger::new(0);
    let mut s = reader(&g, &ledger);
    let opened = run_only(&mut s, BIG_READ);
    let swept = ledger.sweep(&revoked, 1_000_001);
    let taken = s.take_result_or_why(None);

    // Left by the sweep: taken whole.
    let g2 = Arc::new(Graph::new(Store::new(), Realm(48), Namespace(1)));
    let ledger2 = ResultLedger::new(0);
    let mut s2 = reader(&g2, &ledger2);
    let opened2 = run_only(&mut s2, BIG_READ);
    let kept = s2.take_result_or_why(None);
    engram_graph::interp::MEMORY_MAX_MB.store(was, Ordering::SeqCst);

    assert_eq!(opened.first().map(|r| r.0), Some(SUCCESS), "the RUN: {opened:?}");
    assert_eq!(swept, 1, "the fixture: the sweep did not release the revoked session's result");
    match taken {
        Some(Taken::Released { status, message }) => {
            assert_eq!(status, "Neo.ClientError.Security.Unauthorized", "{message}");
            assert!(message.contains("revoked"), "{message}");
        }
        other => panic!("a released result was taken as {other:?}"),
    }
    assert_eq!(opened2.first().map(|r| r.0), Some(SUCCESS), "the RUN: {opened2:?}");
    match kept {
        Some(Taken::Result(t)) => assert_eq!(t.rows, big_result().rows),
        other => panic!("a held result was taken as {other:?}"),
    }
    assert!(s2.take_result_or_why(None).is_none(), "a result is taken once");
}
