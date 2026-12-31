#![allow(clippy::disallowed_methods)]
//! `SHOW PROCEDURES` tells a session of the procedures it may call and of no
//! other: over Bolt, for sessions of different rights, the names listed are
//! those a call of which is not refused for want of a right.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use engram_audit::AuditEvent;
use engram_authz::{
    Action, AuthError, AuthMethod, Authenticator, Credentials, Effect, Grant, LoginThrottle, PolicySnapshot, Principal,
    PrincipalParts, Resource, ThrottleConfig,
};
use engram_bolt::{
    AuditRefused, AuditSink, AuditTicket, BoltServer, BookmarkKey, Decoder, GraphResolver, Pack, ResolveError,
    SessionSecurity,
};
use engram_crypto::{Dek, DeterministicKeyRng, KeyEpoch, KeyId};
use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_proc::{CATALOG, ProcType, ProcedureSignature, PropertyReads};
use engram_store::Store;

const REALM: Realm = Realm(1);
const NS: Namespace = Namespace(1);

/// Who may log on, with which roles; the password is `pw`.
struct Known(BTreeMap<String, BTreeSet<String>>);

impl Authenticator for Known {
    fn accepts(&self, c: &Credentials<'_>) -> bool {
        matches!(c, Credentials::Basic { .. })
    }
    fn authenticate(&self, c: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
        let Credentials::Basic { principal, password } = *c else {
            return Err(AuthError::Malformed);
        };
        let roles = self.0.get(principal).filter(|_| password == "pw").ok_or(AuthError::Unauthenticated)?;
        Ok(Principal::new(PrincipalParts {
            subject: principal.into(),
            issuer: "local".into(),
            realms: [REALM].into_iter().collect(),
            roles: roles.clone(),
            authenticated_at_ms: now_ms,
            method: Some(AuthMethod::Local),
            ..PrincipalParts::default()
        }))
    }
}

/// A trail that takes every record and keeps none.
struct Taken;

impl AuditSink for Taken {
    fn record(
        &self,
        _: u64,
        _: Realm,
        _: Option<&Principal>,
        _: AuditEvent,
    ) -> Result<Option<AuditTicket>, AuditRefused> {
        Ok(None)
    }
}

/// One graph, and what its sessions are decided by.
struct Rig {
    graph: Arc<Graph>,
    security: Arc<SessionSecurity>,
}

fn rig(grants: Vec<Grant>, accounts: &[(&str, &[&str])]) -> Rig {
    let mut policy = PolicySnapshot::new();
    let mut declared = BTreeSet::new();
    let named = grants
        .iter()
        .map(|g| g.role().to_string())
        .chain(accounts.iter().flat_map(|(_, roles)| roles.iter().map(|r| r.to_string())));
    for role in named.collect::<Vec<_>>() {
        if engram_authz::BuiltinRole::parse(&role).is_none() && declared.insert(role.clone()) {
            policy.declare_role(&role, None).expect("role");
        }
    }
    for grant in grants {
        policy.grant(grant).expect("grant");
    }
    let accounts: BTreeMap<String, BTreeSet<String>> =
        accounts.iter().map(|(who, roles)| (who.to_string(), roles.iter().map(|r| r.to_string()).collect())).collect();
    let rng = DeterministicKeyRng::from_seed(9);
    let dek = Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)), &rng).expect("key");
    let clock = AtomicU64::new(1_000_000);
    let policy = Arc::new(policy);
    let security = Arc::new(SessionSecurity {
        authenticator: Arc::new(Known(accounts)),
        policy: Arc::new(move || Arc::clone(&policy)),
        clock: Arc::new(move || clock.load(Ordering::Relaxed)),
        throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
        audit: Arc::new(Taken) as Arc<dyn AuditSink>,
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
    let graph = Arc::new(Graph::new(Store::new(), REALM, NS));
    let seed = parse_statement("CREATE (:Crate {k: 1})-[:ON]->(:Pallet {k: 2})").expect("the seed parses");
    run_query(&graph, &seed, BTreeMap::new()).expect("seeded");
    Rig { graph, security }
}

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

/// A failure's message.
fn why(fields: &[Value]) -> String {
    match fields.first() {
        Some(Value::Map(m)) => match m.get("message") {
            Some(Value::Str(s)) => s.clone(),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

/// `who`'s session on the rig's graph, or, `on_none`, on no graph.
fn session_on(rig: &Rig, who: &str, on_none: bool) -> BoltServer {
    let graph = Arc::clone(&rig.graph);
    let resolver: Arc<GraphResolver> =
        Arc::new(
            move |r: Realm, n: Namespace| {
                if (r, n) == (REALM, NS) { Ok(Arc::clone(&graph)) } else { Err(ResolveError::NotServed) }
            },
        );
    let mut s = BoltServer::routed(resolver, Arc::clone(&rig.graph));
    s.set_security(Arc::clone(&rig.security));
    s.set_peer_addr("10.0.0.7".into());
    s.feed(&V54).expect("handshake");
    let on = [("realm", Value::Int(i64::from(REALM.0))), ("namespace", Value::Int(i64::from(NS.0)))];
    let hello = map(if on_none { &[] } else { &on });
    assert_eq!(replies(&s.feed(&msg(0x01, vec![hello])).expect("hello"))[0].0, 0x70, "HELLO");
    let logon = map(&[("scheme", st("basic")), ("principal", st(who)), ("credentials", st("pw"))]);
    let r = replies(&s.feed(&msg(0x6A, vec![logon])).expect("logon"));
    assert_eq!(r[0].0, 0x70, "{who} logs on: {r:?}");
    s
}

fn session(rig: &Rig, who: &str) -> BoltServer {
    session_on(rig, who, false)
}

/// The records `q` answers, or what it is refused with.
fn run(s: &mut BoltServer, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let mut b = msg(0x10, vec![Pack::Value(st(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    let r = replies(&s.feed(&b).expect("run"));
    if let Some((_, f)) = r.iter().find(|(tag, _)| *tag == 0x7F) {
        assert_eq!(replies(&s.feed(&msg(0x0F, vec![])).expect("reset"))[0].0, 0x70, "RESET");
        return Err(why(f));
    }
    let record = |f: &Vec<Value>| match f.first() {
        Some(Value::List(l)) => l.to_vec(),
        other => panic!("a record that is no list: {other:?}"),
    };
    Ok(r.iter().filter(|(tag, _)| *tag == 0x71).map(|(_, f)| record(f)).collect())
}

/// The bookmark a statement of the session's ends on.
fn bookmark(s: &mut BoltServer) -> String {
    let mut b = msg(0x10, vec![Pack::Value(st("RETURN 1 AS one")), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    let r = replies(&s.feed(&b).expect("run"));
    match r.last().and_then(|(_, f)| f.first()) {
        Some(Value::Map(m)) => match m.get("bookmark") {
            Some(Value::Str(b)) => b.clone(),
            other => panic!("no bookmark: {other:?}"),
        },
        other => panic!("no summary: {other:?}"),
    }
}

/// The names the first column of `q` answers.
fn names(s: &mut BoltServer, q: &str) -> BTreeSet<String> {
    let rows = run(s, q).unwrap_or_else(|e| panic!("{q}: {e}"));
    rows.into_iter()
        .map(|row| match row.first() {
            Some(Value::Str(name)) => name.clone(),
            other => panic!("{q}: no name: {other:?}"),
        })
        .collect()
}

/// Whether a call of `sig` is let past the session's rights. EXPLAIN is
/// authorized as the call is, and runs nothing.
fn is_let(s: &mut BoltServer, sig: &ProcedureSignature) -> bool {
    let given: Vec<&str> = (0..sig.required_args())
        .map(|i| match sig.args[i].ty {
            _ if sig.properties == PropertyReads::InnerStatement(i) => "'RETURN 1 AS one'",
            // What a merge looks for is a map written out.
            ProcType::Map if sig.properties == PropertyReads::AsItsClause => "{}",
            _ => "null",
        })
        .collect();
    match run(s, &format!("EXPLAIN CALL {}({})", sig.display, given.join(", "))) {
        Ok(_) => true,
        Err(why) => !why.contains("this session is not permitted to"),
    }
}

fn allow(role: &str, action: Action) -> Grant {
    Grant::new(role, Effect::Allow, action, Resource::Namespace(REALM, NS)).expect("the model takes it")
}

#[test]
fn a_session_is_told_of_the_procedures_it_may_call_and_of_no_other() {
    const WCC: &str = "engram.algo.wcc.stream";
    let deny = Grant::new("no_wcc", Effect::Deny, Action::Execute, Resource::Procedure(WCC.into()))
        .expect("the model takes it");
    let rig = rig(
        vec![
            allow("reader", Action::Read),
            allow("writer", Action::Write),
            allow("designer", Action::SchemaWrite),
            allow("carrier", Action::Export),
            allow("carrier", Action::Import),
            deny,
        ],
        &[
            ("rea", &["reader"]),
            ("wri", &["reader", "writer"]),
            ("des", &["reader", "designer"]),
            ("car", &["reader", "carrier"]),
            ("den", &["reader", "no_wcc"]),
            ("ten", &["reader", "writer", "tenant_admin:1"]),
            ("ope", &["server_admin"]),
        ],
    );
    let mut told: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for who in ["rea", "wri", "des", "car", "den", "ten"] {
        let mut s = session(&rig, who);
        let listed = names(&mut s, "SHOW PROCEDURES YIELD name RETURN name");
        let callable: BTreeSet<String> =
            CATALOG.iter().filter(|sig| is_let(&mut s, sig)).map(|sig| sig.display.to_string()).collect();
        assert_eq!(listed, callable, "{who} is told of other procedures than it may call");
        // A statement text a call runs is told the same.
        let at = bookmark(&mut s);
        let within = format!(
            "CALL engram.snapshot.run('{at}', 'SHOW PROCEDURES YIELD name RETURN name') YIELD value RETURN value.name"
        );
        assert_eq!(names(&mut s, &within), listed, "{who} is told of other procedures inside a call");
        told.insert(who, listed);
    }
    // The rights do differ, each by what it is for.
    let has = |who: &str, name: &str| told[who].contains(name);
    assert!(has("rea", "db.labels") && has("rea", WCC));
    for (name, who) in [
        ("engram.export.file", "car"),
        ("engram.load.csv", "car"),
        ("engram.identity.adopt", "ten"),
        ("db.create.setNodeVectorProperty", "wri"),
        ("apoc.create.node", "wri"),
        ("apoc.merge.relationship", "wri"),
    ] {
        assert!(!has("rea", name), "a reader is told of `{name}`");
        assert!(has(who, name), "{who} may call `{name}` and is not told of it");
    }
    assert!(!has("den", WCC), "a session is told of a procedure it is denied");
    // Whoever administers the server is on no tenant's graph. It calls the
    // server's procedures, of which no other is told, and lists none: a SHOW
    // reads the graph its session is on.
    let checkpoint = CATALOG.iter().find(|sig| sig.name == "engram.checkpoint").expect("in the catalogue");
    let mut ope = session_on(&rig, "ope", true);
    assert!(is_let(&mut ope, checkpoint), "the server's administrator may not call a procedure of the server");
    assert!(told.values().all(|names| !names.contains(checkpoint.display)), "another is told of a server's procedure");
    let refused = run(&mut ope, "SHOW PROCEDURES").expect_err("a session on no graph lists what reads one");
    assert!(refused.contains("bound to no graph"), "the refusal does not say why: {refused}");
}
