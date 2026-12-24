#![allow(clippy::disallowed_methods)]
//! Single sign-on end to end (security milestone §4.3): bearer tokens from an
//! OpenID Connect provider — a stand-in signing with real ES256 keys — over a
//! real socket. The organisation's realm is the server's binding, set by
//! `BIND ORG` and never read from the token. Roles are the realm's own. A
//! tenant's token confers no server role. A strong login steps up for
//! administration and a password-only one does not. `REVOKE SESSIONS`
//! refuses every token issued before it, and one from another organisation
//! reads nothing of this one's.

#[path = "../../engram-oidc/tests/support/issuer.rs"]
mod issuer;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::{AtRest, Store};
use engram_test_tls::{Stream, pki};
use issuer::MockIssuer;
use serde_json::json;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-sso-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("conf")).expect("dir");
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const AUD: &str = "engram";
/// Where a token carries the roles of [`AUD`], the project: its own claim,
/// which the server reads by default.
const ROLES: &str = "urn:zitadel:iam:org:project:engram:roles";
const ACME: &str = "org-acme";
const GLOBEX: &str = "org-globex";
const OPERATOR: &str = "org-operator";

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// A token for `sub` in `org` holding role keys `roles`, stepped up or not.
fn token(idp: &MockIssuer, sub: &str, org: &str, roles: &[&str], strong: bool) -> String {
    let t = now();
    let grants: serde_json::Map<String, serde_json::Value> = roles
        .iter()
        .map(|r| (r.to_string(), json!({ org: format!("{org}.example") })))
        .collect();
    idp.token(&json!({
        "iss": idp.issuer(),
        "sub": sub,
        "aud": [AUD],
        "iat": t,
        "exp": t + 600,
        "amr": if strong { json!(["pwd", "mfa"]) } else { json!(["pwd"]) },
        "urn:zitadel:iam:user:resourceowner:id": org,
        ROLES: grants,
    }))
}

fn serve(idp: &MockIssuer, d: &Dir) -> SocketAddr {
    serve_with(idp, d, "")
}

/// [`serve`], with `auth` added to the `[auth]` section. The server serves
/// TLS, as a deployment does, and the organisations are bound over it.
fn serve_with(idp: &MockIssuer, d: &Dir, auth: &str) -> SocketAddr {
    serve_sections(idp, d, auth, "")
}

/// [`serve_with`], with `sections` after the rest.
fn serve_sections(idp: &MockIssuer, d: &Dir, auth: &str, sections: &str) -> SocketAddr {
    serve_issuer(idp, d, auth, "", sections)
}

/// [`serve_sections`], with `issuer` added to the issuer's table.
fn serve_issuer(idp: &MockIssuer, d: &Dir, auth: &str, issuer: &str, sections: &str) -> SocketAddr {
    let sec = SecurityConfig::parse(&format!(
        "[auth]\n{auth}\n[[namespace]]\nrealm = 8\nnamespace = 1\n\n\
         [[oidc.issuer]]\nissuer = \"{}\"\naudiences = [\"{AUD}\"]\nsystem_roots = false\nadmin_orgs = [\"{OPERATOR}\"]\n{issuer}\n\
         {}\n\
         [keys]\nkeystore = '{}'\nunlock_file = '{}'\n{sections}",
        idp.issuer(),
        pki().tls_section(),
        d.0.join("conf/keystore").display(),
        d.0.join("conf/unlock").display(),
    ))
    .expect("parses");
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let store = Store::with_at_rest(AtRest::new(ring, Arc::new(engram_server::unix_ms)));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (store, Realm(7), Namespace(1)), cfg);
    });
    addr
}

// ─── Wire ───────────────────────────────────────────────────────────────────

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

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

fn read_one(sock: &mut impl Read) -> (u8, Vec<Value>) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("chunk header");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return (tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect());
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

fn code_of(f: &[Value]) -> String {
    match f.first() {
        Some(Value::Map(m)) => match m.get("code") {
            Some(Value::Str(c)) => c.clone(),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

/// LOGON with a bearer token: the reply's tag and the connection.
fn logon(addr: SocketAddr, token: &str) -> (u8, Stream) {
    logon_as(addr, &[("scheme", s("bearer")), ("credentials", s(token))])
}

/// LOGON with `auth`: the reply's tag and the connection.
fn logon_as(addr: SocketAddr, auth: &[(&str, Value)]) -> (u8, Stream) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70);
    sock.write_all(&msg(0x6A, vec![map(auth)])).expect("logon");
    (read_one(&mut sock).0, sock)
}

fn session(addr: SocketAddr, token: &str) -> Stream {
    let (tag, sock) = logon(addr, token);
    assert_eq!(tag, 0x70, "the token logs on");
    sock
}

fn run(sock: &mut Stream, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_one(sock);
    if tag != 0x70 {
        let code = code_of(&f);
        let _ = read_one(sock);
        sock.write_all(&msg(0x0F, vec![])).expect("reset");
        let _ = read_one(sock);
        return Err(code);
    }
    let mut rows = Vec::new();
    loop {
        let (tag, f) = read_one(sock);
        match tag {
            0x71 => rows.push(match f.into_iter().next() {
                Some(Value::List(l)) => l.to_vec(),
                other => panic!("{other:?}"),
            }),
            0x70 => return Ok(rows),
            other => panic!("unexpected 0x{other:02X}"),
        }
    }
}

fn ok(sock: &mut Stream, q: &str) -> Vec<Vec<Value>> {
    run(sock, q).unwrap_or_else(|c| panic!("{q}: {c}"))
}

const FORBIDDEN: &str = "Neo.ClientError.Security.Forbidden";

/// `BIND ORG …` as `requester` asks it and `approver`, a second security
/// administrator, approves it: a binding decides which realm a whole
/// organisation reads, so it waits for two (remediation plan M13). Whether it
/// waited.
fn bind_org(requester: &mut Stream, approver: &mut Stream, q: &str) -> bool {
    let rows = ok(requester, q);
    let Some(Value::Str(id)) = rows.first().filter(|r| r.get(1) == Some(&s("pending"))).map(|r| r[0].clone()) else {
        return false;
    };
    assert_eq!(
        run(requester, &format!("APPROVE REQUEST '{id}'")).err().as_deref(),
        Some(FORBIDDEN),
        "the requester does not approve its own binding"
    );
    let done = ok(approver, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(done[0][1], s("executed"), "{done:?}");
    true
}

#[test]
fn single_sign_on_binds_each_organisation_to_its_own_realm_and_nothing_crosses() {
    let idp = MockIssuer::start();
    let d = Dir::new();
    let addr = serve(&idp, &d);

    // The operator's security administrator — a strong login from the
    // operator's organisation — binds the tenants' organisations.
    let mut sec = session(addr, &token(&idp, "sam", OPERATOR, &["security_admin"], true));
    let mut sue = session(addr, &token(&idp, "sue", OPERATOR, &["security_admin"], true));
    // Until then a tenant's token belongs to no realm and reads nothing.
    assert_eq!(logon(addr, &token(&idp, "alice", ACME, &["reader"], false)).0, 0x7F);
    bind_org(&mut sec, &mut sue, &format!("BIND ORG '{ACME}' ISSUER '{}' TO REALM 7", idp.issuer()));
    bind_org(&mut sec, &mut sue, &format!("BIND ORG '{GLOBEX}' ISSUER '{}' TO REALM 8", idp.issuer()));

    // Each tenant's administrator — a strong login holding `tenant_admin` in
    // its own organisation — defines what `reader` means in its realm.
    let mut acme_admin = session(addr, &token(&idp, "ann", ACME, &["tenant_admin"], true));
    ok(&mut acme_admin, "CREATE ROLE `reader:7` FOR REALM 7");
    ok(&mut acme_admin, "GRANT READ ON REALM 7 TO `reader:7`");
    ok(&mut acme_admin, "GRANT WRITE ON REALM 7 TO `reader:7`");
    assert_eq!(
        run(&mut acme_admin, "GRANT READ ON REALM 8 TO `reader:7`").err().as_deref(),
        Some(FORBIDDEN),
        "one tenant's administrator grants nothing in another's"
    );
    let mut globex_admin = session(addr, &token(&idp, "gus", GLOBEX, &["tenant_admin"], true));
    ok(&mut globex_admin, "CREATE ROLE `reader:8` FOR REALM 8");
    ok(&mut globex_admin, "GRANT READ ON REALM 8 TO `reader:8`");
    ok(&mut globex_admin, "GRANT WRITE ON REALM 8 TO `reader:8`");

    // The same role key in two organisations is two roles.
    let mut alice = session(addr, &token(&idp, "alice", ACME, &["reader"], false));
    let mut bob = session(addr, &token(&idp, "bob", GLOBEX, &["reader"], false));
    ok(&mut alice, "CREATE (:Plan {v: 'acme'})");
    ok(&mut bob, "CREATE (:Plan {v: 'globex'})");
    assert_eq!(ok(&mut alice, "MATCH (p:Plan) RETURN p.v"), vec![vec![s("acme")]]);
    assert_eq!(ok(&mut bob, "MATCH (p:Plan) RETURN p.v"), vec![vec![s("globex")]]);

    // A token naming another tenant's realm in HELLO is refused.
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[("realm", Value::Int(8))])])).expect("hello");
    let _ = read_one(&mut sock);
    let t = token(&idp, "alice", ACME, &["reader"], false);
    sock.write_all(&msg(0x6A, vec![map(&[("scheme", s("bearer")), ("credentials", s(&t))])]))
        .expect("logon");
    assert_eq!(read_one(&mut sock).0, 0x7F, "acme's token cannot open globex's graph");

    // A tenant's token asserting a server role gets none of it.
    let mut pretender = session(addr, &token(&idp, "mallory", ACME, &["security_admin", "reader"], true));
    assert_eq!(
        run(&mut pretender, "SHOW PRIVILEGES").err().as_deref(),
        Some(FORBIDDEN),
        "a tenant's security_admin role key is not the server's"
    );
    // A password-only operator login does not step up.
    let mut weak = session(addr, &token(&idp, "sam", OPERATOR, &["security_admin"], false));
    assert_eq!(run(&mut weak, "SHOW ROLES").err().as_deref(), Some(FORBIDDEN));

    // REVOKE SESSIONS: alice's open session, and any token issued before it,
    // are refused; a token issued after it is not.
    std::thread::sleep(Duration::from_millis(1100));
    ok(&mut sec, &format!("REVOKE SESSIONS FOR USER 'alice' ISSUER '{}'", idp.issuer()));
    assert_eq!(run(&mut alice, "RETURN 1").err().as_deref(), Some("Neo.ClientError.Security.Unauthorized"));
    assert_eq!(logon(addr, &t).0, 0x7F, "a token issued before the revocation, presented after it");
    std::thread::sleep(Duration::from_millis(1100));
    let mut again = session(addr, &token(&idp, "alice", ACME, &["reader"], false));
    assert_eq!(ok(&mut again, "MATCH (p:Plan) RETURN p.v"), vec![vec![s("acme")]]);

    // Unbinding an organisation takes its members out of the realm.
    ok(&mut sec, &format!("UNBIND ORG '{GLOBEX}' ISSUER '{}'", idp.issuer()));
    assert_eq!(logon(addr, &token(&idp, "bob", GLOBEX, &["reader"], false)).0, 0x7F);
}

/// An organisation binding reaches the sessions already open (remediation
/// plan M5), as a grant change does: a session keeps the organisation its
/// token named, and its realm is that organisation's binding at every
/// statement, not the binding at its LOGON. Unbinding the organisation ends
/// its members' open sessions at their next statement, a transaction's
/// COMMIT included; rebinding it elsewhere ends those in the realm it left.
#[test]
fn unbinding_an_organisation_ends_its_open_sessions_at_the_next_statement() {
    const UNAUTHORIZED: &str = "Neo.ClientError.Security.Unauthorized";
    let idp = MockIssuer::start();
    let d = Dir::new();
    let addr = serve(&idp, &d);
    let mut sec = session(addr, &token(&idp, "sam", OPERATOR, &["security_admin"], true));
    let mut sue = session(addr, &token(&idp, "sue", OPERATOR, &["security_admin"], true));
    let bind = format!("BIND ORG '{ACME}' ISSUER '{}' TO REALM 7", idp.issuer());
    bind_org(&mut sec, &mut sue, &bind);
    let mut acme_admin = session(addr, &token(&idp, "ann", ACME, &["tenant_admin"], true));
    ok(&mut acme_admin, "CREATE ROLE `reader:7` FOR REALM 7");
    ok(&mut acme_admin, "GRANT READ ON REALM 7 TO `reader:7`");
    ok(&mut acme_admin, "GRANT WRITE ON REALM 7 TO `reader:7`");

    let mut alice = session(addr, &token(&idp, "alice", ACME, &["reader"], false));
    ok(&mut alice, "CREATE (:Kept {v: 1})");
    let mut carol = session(addr, &token(&idp, "carol", ACME, &["reader"], false));
    carol.write_all(&msg(0x11, vec![map(&[])])).expect("begin");
    assert_eq!(read_one(&mut carol).0, 0x70, "BEGIN");
    ok(&mut carol, "CREATE (:Buffered {v: 1})");

    ok(&mut sec, &format!("UNBIND ORG '{ACME}' ISSUER '{}'", idp.issuer()));
    assert_eq!(
        run(&mut alice, "MATCH (k:Kept) RETURN count(k)").err().as_deref(),
        Some(UNAUTHORIZED),
        "a session of an unbound organisation read its old realm"
    );
    carol.write_all(&msg(0x12, vec![])).expect("commit");
    let (tag, f) = read_one(&mut carol);
    assert_eq!((tag, code_of(&f).as_str()), (0x7F, UNAUTHORIZED), "a COMMIT after the unbinding");

    // Bound again, its members log on again — and nothing of the refused
    // COMMIT was published.
    bind_org(&mut sec, &mut sue, &bind);
    let mut again = session(addr, &token(&idp, "alice", ACME, &["reader"], false));
    assert_eq!(ok(&mut again, "MATCH (b:Buffered) RETURN count(b)"), vec![vec![Value::Int(0)]]);
    // Moved to another realm, its sessions in the realm it left end too.
    bind_org(&mut sec, &mut sue, &format!("BIND ORG '{ACME}' ISSUER '{}' TO REALM 8", idp.issuer()));
    assert_eq!(
        run(&mut again, "MATCH (k:Kept) RETURN count(k)").err().as_deref(),
        Some(UNAUTHORIZED),
        "a session of an organisation moved to another realm read the realm it left"
    );
}

/// Separation of duties at LOGON (remediation plan M13): a security
/// administrator that binds its own organisation to a tenant's realm gains
/// nothing there. The binding waits for a second security administrator,
/// and even once it is made, a session holding a server role takes no
/// tenant data from any role — not one its token's role keys confer, and
/// not one a tenant's administrator binds to it — while a member of the same
/// organisation holding no server role reads and writes as granted.
#[test]
fn a_security_administrator_binding_its_own_org_to_a_realm_reads_nothing_there() {
    let idp = MockIssuer::start();
    let d = Dir::new();
    let addr = serve(&idp, &d);
    let mut sam = session(addr, &token(&idp, "sam", OPERATOR, &["security_admin"], true));
    let mut sue = session(addr, &token(&idp, "sue", OPERATOR, &["security_admin"], true));
    let waited = bind_org(&mut sam, &mut sue, &format!("BIND ORG '{OPERATOR}' ISSUER '{}' TO REALM 7", idp.issuer()));

    // The organisation's realm is now 7, and its tenant administrator says
    // what `reader` means there.
    let mut ann = session(addr, &token(&idp, "ann", OPERATOR, &["tenant_admin"], true));
    ok(&mut ann, "CREATE ROLE `reader:7` FOR REALM 7");
    ok(&mut ann, "GRANT READ ON REALM 7 TO `reader:7`");
    ok(&mut ann, "GRANT WRITE ON REALM 7 TO `reader:7`");
    // The control: a member of the organisation holding only `reader`.
    let mut otto = session(addr, &token(&idp, "otto", OPERATOR, &["reader"], false));
    ok(&mut otto, "CREATE (:Plan {v: 'ops'})");
    assert_eq!(ok(&mut otto, "MATCH (p:Plan) RETURN p.v"), vec![vec![s("ops")]]);

    // The security administrator's token carries the same role key, and
    // reads and writes nothing.
    let mut both = session(addr, &token(&idp, "sam", OPERATOR, &["security_admin", "reader"], true));
    assert_eq!(
        run(&mut both, "MATCH (p:Plan) RETURN p.v").err().as_deref(),
        Some(FORBIDDEN),
        "a security administrator read the realm it bound its own organisation to"
    );
    assert_eq!(run(&mut both, "CREATE (:Plan {v: 'mine'})").err().as_deref(), Some(FORBIDDEN));
    // Nor does a binding made for it by the tenant's administrator.
    ok(&mut ann, &format!("GRANT ROLE `reader:7` TO USER 'sam' ISSUER '{}'", idp.issuer()));
    let mut bound = session(addr, &token(&idp, "sam", OPERATOR, &["security_admin"], true));
    assert_eq!(run(&mut bound, "MATCH (p:Plan) RETURN p.v").err().as_deref(), Some(FORBIDDEN));
    // It still administers.
    ok(&mut both, "SHOW ROLES");
    assert_eq!(ok(&mut otto, "MATCH (p:Plan) RETURN count(p)"), vec![vec![Value::Int(1)]], "nothing was written");
    assert!(waited, "BIND ORG ran on one security administrator's word");
}

/// A complete access review (remediation plan M14): under single sign-on a
/// token's role keys are where most roles come from, so `SHOW PRIVILEGES`
/// names, beside the identities bound to a grant's role, the organisations
/// whose tokens confer it and by which role key — for a security
/// administrator and for the realm's own administrator alike.
#[test]
fn show_privileges_names_roles_a_token_confers() {
    let idp = MockIssuer::start();
    let d = Dir::new();
    let addr = serve(&idp, &d);
    let mut sam = session(addr, &token(&idp, "sam", OPERATOR, &["security_admin"], true));
    let mut sue = session(addr, &token(&idp, "sue", OPERATOR, &["security_admin"], true));
    bind_org(&mut sam, &mut sue, &format!("BIND ORG '{ACME}' ISSUER '{}' TO REALM 7", idp.issuer()));
    bind_org(&mut sam, &mut sue, &format!("BIND ORG '{GLOBEX}' ISSUER '{}' TO REALM 8", idp.issuer()));
    let mut ann = session(addr, &token(&idp, "ann", ACME, &["tenant_admin"], true));
    ok(&mut ann, "CREATE ROLE `reader:7` FOR REALM 7");
    ok(&mut ann, "GRANT READ ON REALM 7 TO `reader:7`");
    let mut alice = session(addr, &token(&idp, "alice", ACME, &["reader"], false));
    ok(&mut alice, "MATCH (n) RETURN count(n)");

    let conferred = format!("token {} organisation {ACME} role key reader", idp.issuer());
    let names = |rows: &[Vec<Value>]| {
        rows.iter().any(|r| r.iter().any(|v| matches!(v, Value::List(l) if l.contains(&s(&conferred)))))
    };
    for (who, sock) in [("the security administrator", &mut sam), ("realm 7's administrator", &mut ann)] {
        let rows = ok(sock, "SHOW PRIVILEGES ON REALM 7");
        assert!(names(&rows), "{who}'s review does not say a token confers `reader:7`: {rows:?}");
        let rows = ok(sock, "SHOW PRIVILEGES FOR ROLE `reader:7`");
        assert!(names(&rows), "{who}: {rows:?}");
    }
    // Another organisation's tokens carry the same role key, and confer
    // realm 8's role of the name, not this one.
    let rows = ok(&mut sam, "SHOW PRIVILEGES ON REALM 7");
    let globex = |v: &Value| matches!(v, Value::Str(t) if t.contains(GLOBEX));
    assert!(
        !rows.iter().flatten().any(|v| matches!(v, Value::List(l) if l.iter().any(globex))),
        "{rows:?}"
    );
}

/// The live Zitadel suite's provisioning, offline (remediation plan M13): its
/// fixture has one operator identity, so the second principal each `BIND ORG`
/// and `DESTROY KEYS` waits for is a local security and key administrator
/// configured beside the issuer, and administration runs without step-up, as
/// a machine-only deployment runs it. Dual control stays on: the operator
/// cannot approve its own request, and the local administrator's approval
/// runs it.
#[test]
fn a_local_administrator_approves_what_an_operator_from_the_issuer_requests() {
    let idp = MockIssuer::start();
    let d = Dir::new();
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    let verifier = d.0.join("conf/second.phc");
    std::fs::write(&verifier, format!("{phc}\n")).expect("write");
    let addr = serve_with(
        &idp,
        &d,
        &format!(
            "admin_step_up = false\n\n[[auth.local]]\nsubject = \"second\"\nverifier = 'file:{}'\nrealms = []\nroles = [\"security_admin\", \"key_admin\"]\n",
            verifier.display()
        ),
    );
    let mut op = session(addr, &token(&idp, "sam", OPERATOR, &["security_admin", "key_admin"], false));
    let (tag, mut second) = logon_as(
        addr,
        &[("scheme", s("basic")), ("principal", s("second")), ("credentials", s("pw"))],
    );
    assert_eq!(tag, 0x70, "the second operator logs on");
    assert_eq!(logon(addr, &token(&idp, "alice", ACME, &["reader"], false)).0, 0x7F, "an unbound organisation reads nothing");
    for (org, realm) in [(ACME, 7), (GLOBEX, 8)] {
        let waited = bind_org(&mut op, &mut second, &format!("BIND ORG '{org}' ISSUER '{}' TO REALM {realm}", idp.issuer()));
        assert!(waited, "BIND ORG ran on one security administrator's word");
    }
    for (admin, org, realm) in [("ann", ACME, 7), ("gus", GLOBEX, 8)] {
        let mut a = session(addr, &token(&idp, admin, org, &["tenant_admin"], false));
        ok(&mut a, &format!("CREATE ROLE `reader:{realm}` FOR REALM {realm}"));
        ok(&mut a, &format!("GRANT READ ON REALM {realm} TO `reader:{realm}`"));
        ok(&mut a, &format!("GRANT WRITE ON REALM {realm} TO `reader:{realm}`"));
    }
    let mut alice = session(addr, &token(&idp, "alice", ACME, &["reader"], false));
    let mut bob = session(addr, &token(&idp, "bob", GLOBEX, &["reader"], false));
    ok(&mut alice, "CREATE (:Plan {v: 'acme'})");
    ok(&mut bob, "CREATE (:Plan {v: 'globex'})");
    assert_eq!(ok(&mut alice, "MATCH (p:Plan) RETURN p.v"), vec![vec![s("acme")]]);
    assert_eq!(ok(&mut bob, "MATCH (p:Plan) RETURN p.v"), vec![vec![s("globex")]]);

    // The shred: the operator's word is a request, the second's approval
    // runs it, and it takes one tenant's realm and leaves the other's.
    let rows = ok(&mut op, "DESTROY KEYS FOR REALM 8");
    assert_eq!(rows[0][1], s("pending"), "{rows:?}");
    let Value::Str(id) = rows[0][0].clone() else { panic!("a request id: {rows:?}") };
    assert_eq!(
        run(&mut op, &format!("APPROVE REQUEST '{id}'")).err().as_deref(),
        Some(FORBIDDEN),
        "the requester cannot approve its own shred"
    );
    assert_eq!(ok(&mut bob, "MATCH (p:Plan) RETURN p.v"), vec![vec![s("globex")]], "nothing is destroyed yet");
    let done = ok(&mut second, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(done[0][1], s("executed"), "{done:?}");
    assert!(run(&mut bob, "MATCH (p:Plan) RETURN p.v").is_err(), "realm 8 is shredded");
    assert_eq!(ok(&mut alice, "MATCH (p:Plan) RETURN p.v"), vec![vec![s("acme")]], "and realm 7 is untouched");
}

/// A token's metadata past the mapping's bounds — more entries than it
/// takes, or one it cannot read — is left out rather than refusing the LOGON
/// (an owner's decision, 2026-09-29), and the loss showed only as a process
/// counter. The successful login's record says how many entries were left
/// out: a count, and never their names or values.
#[test]
fn a_logon_that_lost_metadata_entries_records_how_many() {
    use base64::Engine as _;
    let idp = MockIssuer::start();
    let d = Dir::new();
    for sub in ["audit", "beacons", "export"] {
        std::fs::create_dir_all(d.0.join(sub)).expect("dir");
    }
    let export = d.0.join("export/audit.jsonl");
    let addr = serve_sections(
        &idp,
        &d,
        "",
        &format!(
            "\n[audit]\ndir = '{}'\nbeacons = '{}'\n[[audit.export]]\nkind = \"jsonl\"\npath = '{}'\n",
            d.0.join("audit").display(),
            d.0.join("beacons/beacons").display(),
            export.display(),
        ),
    );
    // Thirty-four entries the mapping can read, two more than it takes, and
    // one it cannot: three left out.
    let value = base64::engine::general_purpose::STANDARD.encode("md-value");
    let mut metadata: serde_json::Map<String, serde_json::Value> =
        (0..34).map(|i| (format!("md-entry-{i:02}"), json!(value))).collect();
    metadata.insert("md-entry-unreadable".into(), json!("%%% md-unreadable %%%"));
    let t = now();
    let lossy = idp.token(&json!({
        "iss": idp.issuer(),
        "sub": "meta",
        "aud": [AUD],
        "iat": t,
        "exp": t + 600,
        "amr": ["pwd", "mfa"],
        "urn:zitadel:iam:user:resourceowner:id": OPERATOR,
        ROLES: { "security_admin": { OPERATOR: "operator.example" } },
        "urn:zitadel:iam:user:metadata": metadata,
    }));
    let mut lossy = session(addr, &lossy);
    ok(&mut lossy, "SHOW ROLES");
    // The control: a token that carries none.
    let mut whole = session(addr, &token(&idp, "whole", OPERATOR, &["security_admin"], true));
    ok(&mut whole, "SHOW ROLES");

    let logon_of = |who: &str| {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = std::fs::read_to_string(&export).unwrap_or_default();
            let found = text
                .lines()
                .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                .find(|r| r["event"] == "auth_succeeded" && r["subject"] == who);
            if let Some(r) = found {
                return (r, text);
            }
            assert!(Instant::now() < deadline, "no logon of {who}'s in the audit export:\n{text}");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    let (lost, _) = logon_of("meta");
    assert_eq!(lost["method"], "oidc", "{lost}");
    assert_eq!(lost["metadata_not_taken"], 3, "the logon does not say how many metadata entries were left out: {lost}");
    let (kept, text) = logon_of("whole");
    assert!(kept.get("metadata_not_taken").is_none(), "a logon that lost nothing says it lost some: {kept}");
    for needle in ["md-entry", "md-unreadable", "md-value", value.as_str()] {
        assert!(!text.contains(needle), "the audit export names a metadata entry ({needle:?}):\n{text}");
        for entry in std::fs::read_dir(d.0.join("audit")).expect("the trail's directory") {
            let p = entry.expect("entry").path();
            let bytes = std::fs::read(&p).unwrap_or_default();
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
                "{} holds a metadata entry ({needle:?}) in the clear",
                p.display()
            );
        }
    }
}

/// An issuer's `algorithms` are the only ones its tokens are taken in
/// (`[[oidc.issuer]] algorithms`). The provider signs ES256: a server whose
/// issuer lists only RS256 refuses its token at LOGON, and one listing ES256
/// takes the same token.
#[test]
fn a_token_signed_in_an_algorithm_its_issuer_does_not_list_is_refused_at_logon() {
    let idp = MockIssuer::start();
    let t = token(&idp, "sam", OPERATOR, &["security_admin"], true);
    let d = Dir::new();
    let rs256 = serve_issuer(&idp, &d, "", "algorithms = [\"RS256\"]\n", "");
    let (tag, _) = logon(rs256, &t);
    assert_eq!(tag, 0x7F, "an ES256 token was taken by an issuer whose algorithms are RS256 alone");
    let e = Dir::new();
    let es256 = serve_issuer(&idp, &e, "", "algorithms = [\"ES256\"]\n", "");
    let mut sam = session(es256, &t);
    ok(&mut sam, "SHOW ROLES");
}

// ─── Each issuer key the file sets, acted on (remediation plan G7) ──────────

/// A token for the operator's `sam` holding `security_admin`, with `claims`
/// laid over the ones [`token`] gives a strong login: a key set to `null`
/// is taken out.
fn sam_with(idp: &MockIssuer, claims: serde_json::Value) -> String {
    let t = now();
    let mut all = json!({
        "iss": idp.issuer(),
        "sub": "sam",
        "aud": [AUD],
        "iat": t,
        "exp": t + 600,
        "amr": ["pwd", "mfa"],
        "urn:zitadel:iam:user:resourceowner:id": OPERATOR,
        ROLES: { "security_admin": { OPERATOR: "operator.example" } },
    });
    let (Some(all_map), Some(over)) = (all.as_object_mut(), claims.as_object()) else {
        panic!("claims are an object");
    };
    for (k, v) in over {
        if v.is_null() {
            all_map.remove(k);
        } else {
            all_map.insert(k.clone(), v.clone());
        }
    }
    idp.token(&all)
}

/// Whether `token` logs on and holds the operator's `security_admin`, as a
/// strong login: `SHOW ROLES` answers, which a password-only login or a role
/// not taken is refused.
fn administers(addr: SocketAddr, token: &str) -> bool {
    let (tag, mut sock) = logon(addr, token);
    tag == 0x70 && run(&mut sock, "SHOW ROLES").is_ok()
}

/// `org_claim` names the claim a token's organisation is read from: with it
/// set to `org`, the operator's token carrying its organisation there
/// administers, and one carrying it only in the default claim does not.
#[test]
fn an_issuers_org_claim_is_where_a_tokens_organisation_is_read() {
    let idp = MockIssuer::start();
    let d = Dir::new();
    let addr = serve_issuer(&idp, &d, "", "org_claim = \"org\"\n", "");
    let in_org = sam_with(&idp, json!({ "org": OPERATOR, "urn:zitadel:iam:user:resourceowner:id": null }));
    assert!(administers(addr, &in_org), "the organisation in the configured claim was not read");
    let in_default = sam_with(&idp, json!({}));
    assert!(!administers(addr, &in_default), "the organisation was read from the default claim, not the configured one");
}

/// `roles_claim` names the claim a token's role keys are read from: with it
/// set to `roles`, the operator's `security_admin` there administers, and
/// the same role in the default claim is not taken.
#[test]
fn an_issuers_roles_claim_is_where_a_tokens_roles_are_read() {
    let idp = MockIssuer::start();
    let d = Dir::new();
    let addr = serve_issuer(&idp, &d, "", "roles_claim = \"roles\"\n", "");
    let in_roles = sam_with(
        &idp,
        json!({
            "roles": { "security_admin": { OPERATOR: "operator.example" } },
            ROLES: null,
        }),
    );
    assert!(administers(addr, &in_roles), "the role in the configured claim was not taken");
    let in_default = sam_with(&idp, json!({}));
    assert!(!administers(addr, &in_default), "a role was taken from the default claim, not the configured one");
}

/// With no `roles_claim`, a token's roles are read from the own claim of the
/// project its audience names, `urn:zitadel:iam:org:project:<id>:roles`, and
/// never from Zitadel's generic `urn:zitadel:iam:org:project:roles`, which
/// holds the roles of the requesting client's project: a client of another
/// project that put this one in `aud` would have conferred its own roles. A
/// deployment that relies on the generic claim names it.
#[test]
fn by_default_a_tokens_roles_are_read_from_its_projects_own_claim() {
    let idp = MockIssuer::start();
    let generic = json!({
        "urn:zitadel:iam:org:project:roles": { "security_admin": { OPERATOR: "operator.example" } },
        ROLES: null,
    });
    let d = Dir::new();
    let addr = serve_issuer(&idp, &d, "", "", "");
    assert!(administers(addr, &sam_with(&idp, json!({}))), "the role under the project's own claim was not taken");
    assert!(
        !administers(addr, &sam_with(&idp, generic.clone())),
        "a role under the generic claim, the requesting client's project's, was taken by default"
    );
    let e = Dir::new();
    let named = serve_issuer(&idp, &e, "", "roles_claim = \"urn:zitadel:iam:org:project:roles\"\n", "");
    assert!(administers(named, &sam_with(&idp, generic)), "the generic claim, named, was not read");
}

/// `strong_amr` lists the `amr` entries that make a login a step-up: with
/// it set to `hwk`, a login whose `amr` holds `hwk` administers, and one
/// holding `mfa` — strong by default — does not.
#[test]
fn an_issuers_strong_amr_decides_which_logins_step_up() {
    let idp = MockIssuer::start();
    let d = Dir::new();
    let addr = serve_issuer(&idp, &d, "", "strong_amr = [\"hwk\"]\n", "");
    assert!(administers(addr, &sam_with(&idp, json!({ "amr": ["pwd", "hwk"] }))), "an hwk login did not step up");
    assert!(
        !administers(addr, &sam_with(&idp, json!({ "amr": ["pwd", "mfa"] }))),
        "an mfa login stepped up where strong_amr names hwk alone"
    );
}

/// `strong_acr` lists the `acr` values that make a login a step-up: with it
/// set, a password login whose `acr` is listed administers, and one whose
/// `acr` is not, or a server that lists none, does not.
#[test]
fn an_issuers_strong_acr_decides_which_logins_step_up() {
    let idp = MockIssuer::start();
    let d = Dir::new();
    let addr = serve_issuer(&idp, &d, "", "strong_acr = [\"urn:engram:loa:high\"]\n", "");
    let high = sam_with(&idp, json!({ "amr": ["pwd"], "acr": "urn:engram:loa:high" }));
    assert!(administers(addr, &high), "a login at a listed acr did not step up");
    let low = sam_with(&idp, json!({ "amr": ["pwd"], "acr": "urn:engram:loa:low" }));
    assert!(!administers(addr, &low), "a login at an acr the issuer does not list stepped up");
    let e = Dir::new();
    let none = serve_issuer(&idp, &e, "", "", "");
    assert!(!administers(none, &high), "a listed acr stepped up on a server whose issuer lists none");
}

/// `leeway_secs` is the clock skew tolerated on a token's validity period:
/// a token not valid for another minute (`nbf`) is taken with two minutes of
/// leeway, where the default half minute refuses it, and one not valid for
/// another twenty seconds is refused with none, where the default takes it.
/// (A token past its expiry is refused at LOGON whatever the leeway; within
/// it, the refusal is counted against no one.)
#[test]
fn an_issuers_leeway_is_the_skew_its_tokens_validity_is_given() {
    let idp = MockIssuer::start();
    let not_yet = |secs: u64| {
        let t = now();
        sam_with(&idp, json!({ "iat": t, "nbf": t + secs, "exp": t + 600 }))
    };
    let d = Dir::new();
    let wide = serve_issuer(&idp, &d, "", "leeway_secs = 120\n", "");
    assert_eq!(logon(wide, &not_yet(60)).0, 0x70, "a token valid in a minute was refused with two minutes' leeway");
    let e = Dir::new();
    let none = serve_issuer(&idp, &e, "", "leeway_secs = 0\n", "");
    assert_eq!(logon(none, &not_yet(20)).0, 0x7F, "a token valid in twenty seconds was taken with no leeway");
    let f = Dir::new();
    let default = serve_issuer(&idp, &f, "", "", "");
    assert_eq!(logon(default, &not_yet(60)).0, 0x7F, "the control: the default leeway refuses a token valid in a minute");
    assert_eq!(logon(default, &not_yet(20)).0, 0x70, "the control: the default leeway takes a token valid in twenty seconds");
}

/// `[auth] max_token_lifetime_secs` refuses a token valid for longer: at
/// five minutes, a ten-minute token is refused; at two and a half hours, a
/// two-hour token is taken, which the default hour refuses.
#[test]
fn a_token_valid_for_longer_than_the_files_maximum_is_refused() {
    let idp = MockIssuer::start();
    let lasting = |secs: u64| {
        let t = now();
        sam_with(&idp, json!({ "iat": t, "exp": t + secs }))
    };
    let d = Dir::new();
    let short = serve_issuer(&idp, &d, "max_token_lifetime_secs = 300\n", "", "");
    assert_eq!(logon(short, &lasting(600)).0, 0x7F, "a ten-minute token was taken under a five-minute maximum");
    assert_eq!(logon(short, &lasting(240)).0, 0x70, "a four-minute token was refused under a five-minute maximum");
    let e = Dir::new();
    let long = serve_issuer(&idp, &e, "max_token_lifetime_secs = 9000\n", "", "");
    assert_eq!(logon(long, &lasting(7200)).0, 0x70, "a two-hour token was refused under a two-and-a-half-hour maximum");
    let f = Dir::new();
    let default = serve_issuer(&idp, &f, "", "", "");
    assert_eq!(logon(default, &lasting(7200)).0, 0x7F, "the control: the default hour refuses a two-hour token");
}

/// `jwks_uri` is where an issuer's signing keys are fetched, in place of the
/// discovery document: a server given it verifies a token without asking
/// for the document, while one without it asks.
#[test]
fn an_issuers_jwks_uri_is_where_its_keys_are_fetched_without_discovery() {
    let idp = MockIssuer::start();
    let d = Dir::new();
    let addr = serve_issuer(&idp, &d, "", &format!("jwks_uri = \"{}/keys\"\n", idp.issuer()), "");
    assert!(administers(addr, &sam_with(&idp, json!({}))), "a token was not verified against the configured key set");
    assert_eq!(idp.discovery_fetches(), 0, "the discovery document was asked for with jwks_uri set");
    assert!(idp.jwks_fetches() >= 1, "the key set at jwks_uri was never fetched");
    let other = MockIssuer::start();
    let e = Dir::new();
    let discovering = serve_issuer(&other, &e, "", "", "");
    assert!(administers(discovering, &sam_with(&other, json!({}))));
    assert!(other.discovery_fetches() >= 1, "the control: without jwks_uri the discovery document is read");
}

/// `ca` is the authority an issuer's https endpoints are verified against,
/// and the only one, with the system's roots left out: an issuer served over
/// TLS under a certificate of its own authority is trusted when `ca` names
/// that authority — its key set is fetched, and its token administers — and
/// not when `ca` names another, the one the server's own certificate is
/// from. Then the handshake with it fails, nothing is asked of it, and the
/// token is refused at LOGON.
#[test]
fn an_issuers_ca_is_the_authority_its_https_endpoints_are_verified_against() {
    let authority = Arc::new(engram_test_tls::Authority::new("the identity provider's authority"));
    for (ca, trusted) in [(authority.ca_file(), true), (pki().ca_file(), false)] {
        let accept = Arc::clone(&authority);
        let idp = MockIssuer::start_over(Arc::new(move |sock| {
            accept.accept(sock).map(|tls| Box::new(tls) as Box<dyn issuer::Conn>)
        }));
        assert!(idp.issuer().starts_with("https://"), "the stand-in is not served over https: {}", idp.issuer());
        let d = Dir::new();
        let addr = serve_issuer(&idp, &d, "", &format!("ca = '{}'\n", ca.display()), "");
        let token = sam_with(&idp, json!({}));
        if trusted {
            assert!(administers(addr, &token), "a token of an issuer verified against its ca was not accepted");
            assert!(idp.jwks_fetches() >= 1, "the issuer's key set was never fetched over https");
            assert_eq!(idp.handshakes_failed(), 0, "a handshake with the issuer failed under its own ca");
        } else {
            assert_eq!(logon(addr, &token).0, 0x7F, "a token was accepted from an issuer its ca does not verify");
            // The stand-in counts the handshake once its side of it has
            // failed too, which can be just after the client gave up.
            let deadline = Instant::now() + Duration::from_secs(10);
            while idp.handshakes_failed() == 0 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(
                idp.handshakes_failed() >= 1,
                "the server never tried the issuer, so its ca was not what refused it"
            );
            assert_eq!(idp.requests(), 0, "a request reached an issuer whose certificate the ca does not verify");
        }
    }
}

/// Each issuer's `ca` vouches for that issuer's endpoints and no other's:
/// the authorities the issuers name were once pooled, so every issuer
/// trusted every other's authority, and one left at the default
/// `system_roots = true` made every issuer trust the platform's roots. Here
/// the first issuer names its own authority, and its endpoints present a
/// certificate the second issuer's authority made — what holding that
/// authority's key lets its holder do. Its token is refused at LOGON, its
/// handshake failing before anything is asked of it; the second issuer,
/// verified against its own `ca`, is trusted.
#[test]
fn an_issuers_ca_vouches_for_no_other_issuer() {
    let own = engram_test_tls::Authority::new("the first issuer's authority");
    let theirs = Arc::new(engram_test_tls::Authority::new("the second issuer's authority"));
    let served_by = |authority: &Arc<engram_test_tls::Authority>| {
        let accept = Arc::clone(authority);
        MockIssuer::start_over(Arc::new(move |sock| {
            accept.accept(sock).map(|tls| Box::new(tls) as Box<dyn issuer::Conn>)
        }))
    };
    let impostor = served_by(&theirs);
    let other = served_by(&theirs);
    let d = Dir::new();
    let second = format!(
        "\n[[oidc.issuer]]\nissuer = \"{}\"\naudiences = [\"{AUD}\"]\nsystem_roots = false\nadmin_orgs = [\"{OPERATOR}\"]\n\
         ca = '{}'\n",
        other.issuer(),
        theirs.ca_file().display()
    );
    let addr = serve_issuer(&impostor, &d, "", &format!("ca = '{}'\n", own.ca_file().display()), &second);
    assert_eq!(
        logon(addr, &sam_with(&impostor, json!({}))).0,
        0x7F,
        "a token was accepted from an issuer whose endpoints only another issuer's ca verifies"
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while impostor.handshakes_failed() == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(impostor.handshakes_failed() >= 1, "the server never tried the first issuer, so its ca was not what refused it");
    assert_eq!(impostor.requests(), 0, "a request reached an issuer whose certificate its own ca does not verify");
    assert!(
        administers(addr, &sam_with(&other, json!({}))),
        "the control: the second issuer, verified against its own ca, was not trusted"
    );
}

/// `[oidc.issuer.introspection] cache_secs` is how long an answer that a
/// token is active is kept, for the LOGONs that present it: kept for a
/// second, a token the provider then revokes is refused at its next LOGON
/// once the second is over; kept for ten minutes, it still logs on, and the
/// provider is not asked again.
#[test]
fn an_introspection_answer_is_kept_as_long_as_cache_secs_says() {
    for (cache, revoked_bites) in [(1, true), (600, false)] {
        let idp = MockIssuer::start();
        let d = Dir::new();
        let secret = d.0.join("conf/introspection-secret");
        std::fs::write(&secret, "s3cret").expect("write");
        let introspection = format!(
            "[oidc.issuer.introspection]\nendpoint = \"{}/introspect\"\nclient_id = \"engram\"\n\
             client_secret = \"file:{}\"\ncache_secs = {cache}\n",
            idp.issuer(),
            secret.display().to_string().replace('\\', "/")
        );
        let addr = serve_issuer(&idp, &d, "", &introspection, "");
        let token = sam_with(&idp, json!({}));
        let mut sam = session(addr, &token);
        ok(&mut sam, "SHOW ROLES");
        idp.deactivate(&token);
        std::thread::sleep(Duration::from_millis(1500));
        let asked = idp.requests();
        let (tag, _) = logon(addr, &token);
        if revoked_bites {
            assert_eq!(tag, 0x7F, "a revoked token logged on past its one-second cache");
            assert!(idp.requests() > asked, "the provider was not asked again once the answer's second was over");
        } else {
            assert_eq!(tag, 0x70, "a token revoked a moment ago was refused while its answer is kept for ten minutes");
            assert_eq!(idp.requests(), asked, "the provider was asked again while its answer is kept");
        }
    }
}

/// `metadata_claim` names the claim a token's metadata is read from: with
/// it set to `md`, thirty-five entries there are read — two past what the
/// mapping takes, and one it cannot read, so the login's record says three
/// were left out — and the same entries in the default claim are not read.
#[test]
fn an_issuers_metadata_claim_is_where_a_tokens_metadata_is_read() {
    use base64::Engine as _;
    let idp = MockIssuer::start();
    let d = Dir::new();
    for sub in ["audit", "beacons", "export"] {
        std::fs::create_dir_all(d.0.join(sub)).expect("dir");
    }
    let export = d.0.join("export/audit.jsonl");
    let addr = serve_issuer(
        &idp,
        &d,
        "",
        "metadata_claim = \"md\"\n",
        &format!(
            "\n[audit]\ndir = '{}'\nbeacons = '{}'\n[[audit.export]]\nkind = \"jsonl\"\npath = '{}'\n",
            d.0.join("audit").display(),
            d.0.join("beacons/beacons").display(),
            export.display(),
        ),
    );
    let value = base64::engine::general_purpose::STANDARD.encode("md-value");
    let mut metadata: serde_json::Map<String, serde_json::Value> =
        (0..34).map(|i| (format!("md-entry-{i:02}"), json!(value))).collect();
    metadata.insert("md-entry-unreadable".into(), json!("%%% md-unreadable %%%"));
    let mut read = session(addr, &sam_with(&idp, json!({ "sub": "configured", "md": metadata.clone() })));
    ok(&mut read, "SHOW ROLES");
    let mut unread = session(
        addr,
        &sam_with(&idp, json!({ "sub": "default", "urn:zitadel:iam:user:metadata": metadata })),
    );
    ok(&mut unread, "SHOW ROLES");
    let logon_of = |who: &str| {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = std::fs::read_to_string(&export).unwrap_or_default();
            let found = text
                .lines()
                .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                .find(|r| r["event"] == "auth_succeeded" && r["subject"] == who);
            if let Some(r) = found {
                return r;
            }
            assert!(Instant::now() < deadline, "no logon of {who}'s in the audit export:\n{text}");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    let configured = logon_of("configured");
    assert_eq!(
        configured["metadata_not_taken"], 3,
        "the metadata in the configured claim was not read: {configured}"
    );
    let default = logon_of("default");
    assert!(
        default.get("metadata_not_taken").is_none(),
        "the metadata in the default claim was read where the issuer names another: {default}"
    );
}
