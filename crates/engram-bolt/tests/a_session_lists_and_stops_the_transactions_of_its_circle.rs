// Real threads: a statement that runs while another session asks of it is the
// behaviour under test.
#![allow(clippy::disallowed_methods)]
//! `SHOW TRANSACTIONS` and `TERMINATE TRANSACTIONS` over Bolt: a session is
//! told of its own identity's transactions and of those its rights reach, and
//! stops no other; what it is not told of is answered as what isn't there.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_audit::AuditEvent;
use engram_authz::{
    Action, AuthError, AuthMethod, Authenticator, Credentials, Effect, Grant, LoginThrottle, PolicySnapshot, Principal,
    PrincipalParts, Resource, ThrottleConfig,
};
use engram_bolt::{
    AuditRefused, AuditSink, AuditTicket, BoltServer, BookmarkKey, Decoder, GraphResolver, LaneClass, LaneWatch, Pack,
    ResolveError, SessionSecurity, StatementRegistry,
};
use engram_crypto::column::Mode;
use engram_crypto::{Dek, DeterministicKeyRng, KeyEpoch, KeyId, KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable};
use engram_cypher::Value;
use engram_graph::{ColumnCatalog, ColumnDef, ColumnPhase, Graph};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const NS: Namespace = Namespace(1);

/// Who may log on: the realm, and the roles; the password is `pw`.
struct Known(BTreeMap<String, (u32, BTreeSet<String>)>);

impl Authenticator for Known {
    fn accepts(&self, c: &Credentials<'_>) -> bool {
        matches!(c, Credentials::Basic { .. })
    }
    fn authenticate(&self, c: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
        let Credentials::Basic { principal, password } = *c else {
            return Err(AuthError::Malformed);
        };
        let (realm, roles) = self.0.get(principal).filter(|_| password == "pw").ok_or(AuthError::Unauthenticated)?;
        Ok(Principal::new(PrincipalParts {
            subject: principal.into(),
            issuer: "local".into(),
            realms: [Realm(*realm)].into_iter().collect(),
            roles: roles.clone(),
            authenticated_at_ms: now_ms,
            method: Some(AuthMethod::Local),
            ..PrincipalParts::default()
        }))
    }
}

/// A trail that keeps what was done, by the realm it was filed under, and may
/// be told to take nothing more of it.
#[derive(Default)]
struct Trail {
    done: Mutex<Vec<(Realm, String)>>,
    refuses: std::sync::atomic::AtomicBool,
}

impl AuditSink for Trail {
    fn record(
        &self,
        _: u64,
        realm: Realm,
        _: Option<&Principal>,
        event: AuditEvent,
    ) -> Result<Option<AuditTicket>, AuditRefused> {
        if let AuditEvent::Privileged { op, .. } = event {
            if self.refuses.load(Ordering::Relaxed) {
                return Err(AuditRefused);
            }
            self.done.lock().expect("the trail").push((realm, op));
        }
        Ok(None)
    }
}

/// Two realms' graphs, one list of what runs on them, and who may ask.
struct Rig {
    graphs: Vec<Arc<Graph>>,
    security: Option<Arc<SessionSecurity>>,
    statements: Arc<StatementRegistry>,
    trail: Arc<Trail>,
    clock: Arc<AtomicU64>,
    connections: AtomicU64,
}

fn rig(authenticates: bool) -> Rig {
    // 2023-11-14T22:13:20Z.
    engram_bolt::set_wall_clock_probe(Box::new(|| 1_700_000_000_000u64));
    let mut policy = PolicySnapshot::new();
    for realm in [1u32, 2] {
        let role = format!("reader{realm}");
        policy.declare_role(&role, None).expect("role");
        for action in [Action::Read, Action::Write] {
            let on = Resource::Namespace(Realm(realm), NS);
            policy.grant(Grant::new(&role, Effect::Allow, action, on).expect("the model takes it")).expect("grant");
        }
    }
    let accounts = [
        ("ada", 1, vec!["reader1"]),
        ("bob", 1, vec!["reader1"]),
        ("cyd", 2, vec!["reader2"]),
        ("ten", 1, vec!["reader1", "tenant_admin:1"]),
        ("ope", 1, vec!["server_admin"]),
    ];
    let accounts = accounts
        .into_iter()
        .map(|(who, realm, roles)| (who.to_string(), (realm, roles.into_iter().map(str::to_string).collect())))
        .collect();
    let dek = Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)), &DeterministicKeyRng::from_seed(9)).expect("key");
    let policy = Arc::new(policy);
    let trail = Arc::new(Trail::default());
    let security = Arc::new(SessionSecurity {
        authenticator: Arc::new(Known(accounts)),
        policy: Arc::new(move || Arc::clone(&policy)),
        clock: Arc::new(|| 1_000_000u64),
        throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
        audit: Arc::clone(&trail) as Arc<dyn AuditSink>,
        bookmarks: Arc::new(BookmarkKey::new(&dek)),
        max_token_lifetime_ms: None,
        default_namespace: NS,
        admin: None,
        admin_step_up: false,
        prepare: None,
        keys_unavailable: None,
        limits: None,
        certificate_revoked: None,
    });
    let clock = Arc::new(AtomicU64::new(5_000));
    let now = Arc::clone(&clock);
    let statements = StatementRegistry::new(0, Arc::new(move || now.load(Ordering::Relaxed))).with_transaction_ids([7; 32]);
    Rig {
        graphs: [1, 2].into_iter().map(|r| Arc::new(Graph::new(Store::new(), Realm(r), NS))).collect(),
        security: authenticates.then_some(security),
        statements: Arc::new(statements),
        trail,
        clock,
        connections: AtomicU64::new(1),
    }
}

const RUN: u8 = 0x10;
const BEGIN: u8 = 0x11;
const COMMIT: u8 = 0x12;
const ROLLBACK: u8 = 0x13;
const RESET: u8 = 0x0F;
const PULL: u8 = 0x3F;

/// Bolt 5.4 alone, in the handshake.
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

/// `(tag, fields)` for each message of a reply.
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

/// `who`'s session over TLS, on the graph of `realm`. The server's
/// administrator names no graph and is on none: whoever administers
/// the server opens no tenant's, whatever else it holds.
fn session(rig: &Rig, who: &str, realm: u32) -> BoltServer {
    let graphs = rig.graphs.clone();
    let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
        graphs.iter().find(|g| (g.realm(), g.namespace()) == (r, n)).cloned().ok_or(ResolveError::NotServed)
    });
    let mut s = BoltServer::routed(resolver, Arc::clone(&rig.graphs[0]));
    if let Some(security) = rig.security.as_ref() {
        s.set_security(Arc::clone(security));
    }
    let id = rig.connections.fetch_add(1, Ordering::Relaxed);
    rig.statements.open(id);
    s.set_connection_id(id);
    s.set_statements(Arc::clone(&rig.statements));
    s.set_transport(true, false);
    s.set_peer_addr("10.0.0.7".into());
    s.feed(&V54).expect("handshake");
    let on = [("realm", Value::Int(i64::from(realm))), ("namespace", Value::Int(i64::from(NS.0)))];
    let hello = map(if who == "ope" { &[] } else { &on });
    assert_eq!(replies(&s.feed(&msg(0x01, vec![hello])).expect("hello"))[0].0, 0x70, "HELLO");
    let logon = map(&[("scheme", st("basic")), ("principal", st(who)), ("credentials", st("pw"))]);
    let r = replies(&s.feed(&msg(0x6A, vec![logon])).expect("logon"));
    assert_eq!(r[0].0, 0x70, "{who} logs on: {r:?}");
    s
}

/// The code and message of a refusal among `replies`.
fn refusal(replies: &[(u8, Vec<Value>)]) -> Option<(String, String)> {
    let (_, fields) = replies.iter().find(|(tag, _)| *tag == 0x7F)?;
    let Some(Value::Map(m)) = fields.first() else { panic!("a failure of {fields:?}") };
    let of = |k: &str| match m.get(k) {
        Some(Value::Str(s)) => s.clone(),
        other => panic!("a failure's {k} is {other:?}"),
    };
    Some((of("code"), of("message")))
}

/// The rows of `q`, each by its columns, or its refusal's code and message.
fn run_with(s: &mut BoltServer, q: &str, params: &[(&str, Value)]) -> Result<Vec<BTreeMap<String, Value>>, (String, String)> {
    let mut b = msg(RUN, vec![Pack::Value(st(q)), map(params), map(&[])]);
    b.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    let r = replies(&s.feed(&b).expect("run"));
    if let Some(refused) = refusal(&r) {
        assert_eq!(replies(&s.feed(&msg(RESET, vec![])).expect("reset"))[0].0, 0x70, "RESET");
        return Err(refused);
    }
    let Some(Value::Map(opened)) = r[0].1.first() else { panic!("no summary: {r:?}") };
    let Some(Value::List(fields)) = opened.get("fields") else { panic!("no fields: {opened:?}") };
    let names: Vec<String> = fields
        .iter()
        .map(|f| match f {
            Value::Str(name) => name.clone(),
            other => panic!("a field of {other:?}"),
        })
        .collect();
    let row = |f: &Vec<Value>| -> BTreeMap<String, Value> {
        match f.first() {
            Some(Value::List(l)) => names.iter().cloned().zip(l.iter().cloned()).collect(),
            other => panic!("a record of {other:?}"),
        }
    };
    Ok(r.iter().filter(|(tag, _)| *tag == 0x71).map(|(_, f)| row(f)).collect())
}

fn run(s: &mut BoltServer, q: &str) -> Vec<BTreeMap<String, Value>> {
    run_with(s, q, &[]).unwrap_or_else(|e| panic!("{q}: {e:?}"))
}

fn say(s: &mut BoltServer, tag: u8) -> Vec<(u8, Vec<Value>)> {
    let fields = if tag == BEGIN { vec![map(&[])] } else { Vec::new() };
    replies(&s.feed(&msg(tag, fields)).expect("fed"))
}

fn string(row: &BTreeMap<String, Value>, column: &str) -> String {
    match row.get(column) {
        Some(Value::Str(s)) => s.clone(),
        other => panic!("`{column}` is {other:?} in {row:?}"),
    }
}

/// Whose transactions `s` is told of, its own statement's among them.
fn told_of(s: &mut BoltServer) -> Vec<String> {
    let mut who: Vec<String> = run(s, "SHOW TRANSACTIONS").iter().map(|r| string(r, "username")).collect();
    who.sort();
    who
}

/// The id of the one transaction of `who` that `s` sees between two statements.
fn idle_of(s: &mut BoltServer, who: &str) -> String {
    let rows = run_with(
        s,
        "SHOW TRANSACTIONS YIELD * WHERE username = $who AND currentQueryId = ''",
        &[("who", st(who))],
    )
    .expect("listed");
    assert_eq!(rows.len(), 1, "{who} has one idle transaction: {rows:?}");
    string(&rows[0], "transactionId")
}

const TERMINATED: &str = "Neo.ClientError.Transaction.Terminated";

/// Reads for longer than any test waits, and names what no other text does.
const SLOW: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                    WITH a, b, c WHERE a + b + c < 0 AND $secret <> 'pebble' RETURN count(*) AS n";

#[test]
fn a_session_is_told_of_its_own_identity_and_of_what_its_rights_reach() {
    let rig = rig(true);
    let mut held: Vec<BoltServer> = [("ada", 1), ("ada", 1), ("bob", 1), ("cyd", 2)]
        .into_iter()
        .map(|(who, realm)| {
            let mut s = session(&rig, who, realm);
            assert_eq!(say(&mut s, BEGIN)[0].0, 0x70, "BEGIN");
            s
        })
        .collect();
    // An administrator's share needs TLS, as an administrative statement does:
    // `an_administrative_statement.rs` asks it of a session without.
    for (who, realm, sees) in [
        ("ada", 1, vec!["ada", "ada", "ada"]),
        ("bob", 1, vec!["bob", "bob"]),
        ("cyd", 2, vec!["cyd", "cyd"]),
        ("ten", 1, vec!["ada", "ada", "bob", "ten"]),
        ("ope", 1, vec!["ada", "ada", "bob", "cyd", "ope"]),
    ] {
        let mut s = session(&rig, who, realm);
        assert_eq!(told_of(&mut s), sees, "{who} is told of other transactions than its circle's");
    }
    // Ended, a transaction is listed no more.
    let mut ada = held.remove(0);
    assert_eq!(say(&mut ada, ROLLBACK)[0].0, 0x70, "ROLLBACK");
    assert_eq!(told_of(&mut ada), ["ada", "ada"], "an ended transaction is still listed");
}

#[test]
fn a_row_says_what_neo4js_does_of_an_own_transaction() {
    let rig = rig(true);
    let mut ada = session(&rig, "ada", 1);
    let few: BTreeSet<String> = run(&mut ada, "SHOW TRANSACTIONS").remove(0).into_keys().collect();
    let shown: BTreeSet<String> = [
        "database", "transactionId", "currentQueryId", "connectionId", "clientAddress", "username", "currentQuery",
        "startTime", "status", "elapsedTime",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(few, shown, "the columns without a YIELD are others");
    say(&mut ada, BEGIN);
    rig.clock.fetch_add(61_500, Ordering::Relaxed);
    let q = "SHOW TRANSACTIONS YIELD *";
    let row = run(&mut ada, q).remove(0);
    assert_eq!(row.len(), 39, "the columns of YIELD * are others: {:?}", row.keys());
    for (column, holds) in [
        ("database", "neo4j"),
        ("username", "ada"),
        ("currentQuery", q),
        ("clientAddress", "10.0.0.7"),
        ("status", "Running"),
        // The clock on the wall less the 61.5 seconds it has been open.
        ("startTime", "2023-11-14T22:12:18.5Z"),
        ("currentQueryStartTime", "2023-11-14T22:13:20Z"),
    ] {
        assert_eq!(string(&row, column), holds, "`{column}` of an own transaction");
    }
    assert_eq!(
        row.get("elapsedTime"),
        Some(&Value::Duration { months: 0, days: 0, seconds: 61, nanos: 500_000_000 }),
        "how long it has been open"
    );
    // The statement is in the transaction, not one of its own.
    assert!(string(&row, "transactionId").starts_with("neo4j-transaction-"));
    assert_eq!(run(&mut ada, "SHOW TRANSACTIONS").len(), 1, "a statement of an open transaction is listed as another");
}

#[test]
fn an_id_of_anothers_is_answered_as_an_id_nobody_has_and_stops_nothing() {
    let rig = rig(true);
    let (mut ada, mut bob, mut ten) = (session(&rig, "ada", 1), session(&rig, "bob", 1), session(&rig, "ten", 1));
    let mut cyd = session(&rig, "cyd", 2);
    say(&mut ada, BEGIN);
    say(&mut cyd, BEGIN);
    let hers = idle_of(&mut ten, "ada");
    let elsewhere = idle_of(&mut session(&rig, "ope", 1), "cyd");
    for (who, id) in [(&mut bob, &hers), (&mut ten, &elsewhere)] {
        let asked = [("ids", Value::List(vec![st(id), st("neo4j-transaction-12")].into()))];
        let rows = run_with(who, "TERMINATE TRANSACTIONS $ids", &asked).expect("answered");
        let without_id: Vec<BTreeMap<String, Value>> = rows
            .into_iter()
            .map(|mut r| {
                r.remove("transactionId");
                r
            })
            .collect();
        assert_eq!(without_id[0], without_id[1], "another's transaction is told apart from one that isn't there");
        assert_eq!(string(&without_id[0], "message"), "Transaction not found.");
        assert_eq!(run_with(who, "SHOW TRANSACTIONS $ids", &asked).expect("answered").len(), 0, "another's id is listed");
    }
    assert!(rig.trail.done.lock().expect("the trail").is_empty(), "an act that was not done is on the record");
    run(&mut ada, "CREATE (:Crate {k: 1})");
    assert_eq!(say(&mut ada, COMMIT)[0].0, 0x70, "a transaction another could not stop did not commit");
}

#[test]
fn an_idle_transaction_that_is_terminated_runs_and_publishes_nothing_more() {
    let rig = rig(true);
    let (mut ada, mut other) = (session(&rig, "ada", 1), session(&rig, "ada", 1));
    for last in [RUN, COMMIT] {
        say(&mut ada, BEGIN);
        run(&mut ada, "CREATE (:Crate {k: 1})");
        let id = idle_of(&mut other, "ada");
        let rows = run(&mut other, &format!("TERMINATE TRANSACTIONS '{id}'"));
        assert_eq!(string(&rows[0], "message"), "Transaction terminated.");
        assert_eq!(string(&rows[0], "username"), "ada");
        let listed = run(&mut other, &format!("SHOW TRANSACTIONS '{id}' YIELD status"));
        assert!(string(&listed[0], "status").starts_with("Terminated"), "a terminated transaction is listed as {listed:?}");
        let answered = if last == COMMIT {
            refusal(&say(&mut ada, COMMIT))
        } else {
            run_with(&mut ada, "CREATE (:Crate {k: 2})", &[]).err()
        };
        let (code, message) = answered.expect("a terminated transaction went on");
        assert_eq!(code, TERMINATED);
        assert!(message.contains("has been terminated"), "the refusal does not say why: {message}");
        say(&mut ada, RESET);
        let rows = run(&mut other, &format!("TERMINATE TRANSACTIONS '{id}'"));
        assert_eq!(string(&rows[0], "message"), "Transaction not found.", "an ended transaction is found");
        let crates = run(&mut other, "MATCH (c:Crate) RETURN count(c) AS n").remove(0);
        assert_eq!(crates.get("n"), Some(&Value::Int(0)), "a terminated transaction published what it wrote");
    }
}

#[test]
fn a_terminate_that_cannot_be_answered_stops_nothing() {
    let rig = rig(true);
    let (mut ada, mut other) = (session(&rig, "ada", 1), session(&rig, "ada", 1));
    say(&mut ada, BEGIN);
    run(&mut ada, "CREATE (:Crate {k: 1})");
    let id = idle_of(&mut other, "ada");
    let refused = run_with(&mut other, &format!("TERMINATE TRANSACTIONS '{id}' YIELD reason"), &[]);
    assert!(refused.is_err(), "a column there is not was answered: {refused:?}");
    let answered = run(&mut other, "TERMINATE TRANSACTIONS 'neo4j-transaction-12' YIELD message");
    assert_eq!(string(&answered[0], "message"), "Transaction not found.", "the control: a column there is is answered");
    for q in ["TERMINATE TRANSACTIONS 'crate'", "SHOW TRANSACTIONS 'neo4j-transaction-'"] {
        let answered = run_with(&mut other, q, &[]);
        let (_, message) = answered.expect_err("what is no id was taken for one");
        assert!(message.starts_with("Could not parse id"), "`{q}`: {message}");
    }
    assert_eq!(say(&mut ada, COMMIT)[0].0, 0x70, "a statement that was refused stopped a transaction");
}

/// Its place in a registry that did not open the connection is kept from the
/// BEGIN to the end, through the statements between.
#[test]
fn a_transaction_of_a_connection_nobody_opened_is_listed_until_it_ends() {
    let rig = rig(true);
    let (mut ada, mut other) = (session(&rig, "ada", 1), session(&rig, "ada", 1));
    ada.set_connection_id(900);
    say(&mut ada, BEGIN);
    run(&mut ada, "CREATE (:Crate {k: 1})");
    let id = idle_of(&mut other, "ada");
    run(&mut other, &format!("TERMINATE TRANSACTIONS '{id}'"));
    assert_eq!(refusal(&say(&mut ada, COMMIT)).expect("it went on").0, TERMINATED);
    assert_eq!(told_of(&mut other), ["ada"], "an ended transaction is still listed");
}

/// A failure's code and message, or none.
type Failure = Option<(String, String)>;

/// `SLOW` running on a thread of its own as `who` of realm 1, once `watcher`
/// sees it, with its row as `watcher` is told it.
fn running(
    rig: &Rig,
    who: &str,
    watcher: &mut BoltServer,
) -> (std::thread::JoinHandle<Failure>, BTreeMap<String, Value>) {
    let mut s = session(rig, who, 1);
    let ran = std::thread::spawn(move || run_with(&mut s, SLOW, &[("secret", st("granite"))]).err());
    let began = Instant::now();
    loop {
        let rows = run(watcher, "SHOW TRANSACTIONS YIELD * WHERE currentQuery CONTAINS 'UNWIND'");
        // Its own statement names the word too.
        if let Some(row) = rows.into_iter().find(|r| string(r, "username") == who) {
            return (ran, row);
        }
        assert!(!ran.is_finished(), "the statement to watch ended: {:?}", ran.join());
        assert!(began.elapsed() < Duration::from_secs(20), "a running statement is not listed");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_running_statement_is_shown_and_stopped_by_who_may() {
    let rig = rig(true);
    let mut ten = session(&rig, "ten", 1);
    let mut ope = session(&rig, "ope", 1);
    // The realm's administrator is told the text, and no parameter's value.
    let (ran, row) = running(&rig, "ada", &mut ten);
    assert_eq!(string(&row, "currentQuery"), SLOW, "a realm's administrator is told another text");
    assert!(!format!("{row:?}").contains("granite"), "a parameter's value is shown: {row:?}");
    assert_eq!(row.get("parameters"), Some(&Value::Map([("secret".to_string(), Value::Null)].into_iter().collect())));
    // The operator is told that it runs, and not what.
    let id = string(&row, "transactionId");
    let told = run(&mut ope, &format!("SHOW TRANSACTIONS '{id}' YIELD *")).remove(0);
    assert!(!format!("{told:?}").contains("UNWIND"), "the operator is shown a tenant's statement: {told:?}");
    assert_eq!(string(&told, "username"), "ada");
    // Off the record nothing of another's is stopped.
    rig.trail.refuses.store(true, Ordering::Relaxed);
    let refused = run_with(&mut ope, &format!("TERMINATE TRANSACTIONS '{id}'"), &[]).expect_err("stopped off the record");
    assert_eq!(refused.0, "Neo.TransientError.General.AuditUnavailable");
    rig.trail.refuses.store(false, Ordering::Relaxed);
    assert_eq!(run(&mut ope, &format!("SHOW TRANSACTIONS '{id}'")).len(), 1, "an act that was not recorded was done");
    let rows = run(&mut ope, &format!("TERMINATE TRANSACTIONS '{id}'"));
    assert_eq!(string(&rows[0], "message"), "Transaction terminated.");
    let (code, message) = ran.join().expect("joined").expect("a terminated statement answered");
    assert_eq!(code, TERMINATED);
    assert!(message.contains("Explicitly terminated by the user"), "{message}");
    let done = rig.trail.done.lock().expect("the trail").clone();
    assert_eq!(done, [(Realm(1), "TERMINATE TRANSACTION".to_string())], "what was done is recorded otherwise");
}

/// A graph of realm 1 on a store sealed at rest. One that isn't runs no
/// statement once its graph encrypts a property.
fn sealed_graph() -> Arc<Graph> {
    let rng = Arc::new(DeterministicKeyRng::from_seed(11));
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    ring.provision(Realm(1), 1).expect("the realm's key");
    let store = Store::with_at_rest(AtRest::new(ring, Arc::new(|| 1)));
    Arc::new(Graph::new(store, Realm(1), NS))
}

#[test]
fn where_a_graph_encrypts_a_property_another_is_told_a_statement_with_marks_for_its_literals() {
    let mut rig = rig(true);
    rig.graphs[0] = sealed_graph();
    let mut encrypted = ColumnCatalog::default();
    encrypted.columns.insert(
        "secret".into(),
        ColumnDef { mode: Mode::Randomized, keys: Vec::new(), audit_reads: false, state: ColumnPhase::Shredded },
    );
    rig.graphs[0].set_columns(encrypted).expect("installed");
    let mut ten = session(&rig, "ten", 1);
    let (ran, row) = running(&rig, "ada", &mut ten);
    let told = string(&row, "currentQuery");
    assert!(told.contains("UNWIND range(?, ?)"), "the statement's shape is not told: {told}");
    assert!(!told.contains("pebble") && !told.contains("3000"), "a literal is told beside an encrypted property: {told}");
    let mut ada = session(&rig, "ada", 1);
    let own = run(&mut ada, "SHOW TRANSACTIONS YIELD currentQuery WHERE currentQuery CONTAINS 'pebble'");
    assert!(own.iter().any(|r| string(r, "currentQuery") == SLOW), "an identity is not told its own text");
    run(&mut ten, &format!("TERMINATE TRANSACTIONS '{}'", string(&row, "transactionId")));
    assert_eq!(ran.join().expect("joined").expect("a terminated statement answered").0, TERMINATED);
}

#[test]
fn an_id_says_nothing_of_how_many_there_are() {
    let rig = rig(true);
    let mut held = Vec::new();
    for _ in 0..8 {
        let mut s = session(&rig, "ada", 1);
        say(&mut s, BEGIN);
        held.push(s);
    }
    let rows = run(&mut session(&rig, "ada", 1), "SHOW TRANSACTIONS YIELD transactionId");
    let mut numbers: Vec<u64> = rows
        .iter()
        .map(|r| string(r, "transactionId").strip_prefix("neo4j-transaction-").and_then(|n| n.parse().ok()).expect("a number"))
        .collect();
    numbers.sort_unstable();
    assert_eq!(numbers.len(), 9);
    assert!(numbers.windows(2).all(|w| w[1] - w[0] > 1_000), "ids stand beside each other: {numbers:?}");
}

#[test]
fn where_nobody_logs_on_everybody_is_told_everything() {
    let rig = rig(false);
    let (mut one, mut two) = (session(&rig, "ada", 1), session(&rig, "bob", 2));
    say(&mut one, BEGIN);
    let rows = run(&mut two, "SHOW TRANSACTIONS WHERE currentQuery = ''");
    assert_eq!(rows.len(), 1, "an open transaction is not listed to all: {rows:?}");
    let id = string(&rows[0], "transactionId");
    run(&mut two, &format!("TERMINATE TRANSACTION '{id}' YIELD message"));
    assert_eq!(refusal(&say(&mut one, COMMIT)).expect("it went on").0, TERMINATED);
}

/// A RUN of `q`, as a connection's reader classes it.
fn class_of(q: &str) -> LaneClass {
    let mut w = LaneWatch::new();
    w.saw(&V54);
    let class = w.saw(&msg(RUN, vec![Pack::Value(st(q)), map(&[]), map(&[])]));
    assert_eq!(w.saw(&msg(PULL, vec![map(&[("n", Value::Int(-1))])])), class, "the PULL of `{q}` goes another way than its RUN");
    class
}

#[test]
fn who_asks_what_runs_needs_no_worker() {
    for q in ["SHOW TRANSACTIONS", "TERMINATE TRANSACTIONS 'neo4j-transaction-1'"] {
        assert_eq!(class_of(q), LaneClass::Setup, "`{q}` waits for a worker");
    }
    assert_eq!(class_of("SHOW TRANSACTIONS YIELD * RETURN range(1, 9)"), LaneClass::Heavy);
}
