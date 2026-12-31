#![allow(clippy::disallowed_methods)]
//! Administration end to end (security milestone §4.4–§4.7): administrative
//! statements over a real socket against a server built from a configuration
//! file, sealing at rest, with an audit trail. What each built-in role may
//! and may not do, separation of duties, a tenant's data granted by that
//! tenant alone, revocation biting at the next statement, time-boxed grants,
//! `REVOKE SESSIONS`, and the tenant shred under dual control — with the
//! neighbouring tenant untouched and everything on the record.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_server::ServerConfig;
use engram_store::{AtRest, Store, StoredValue};
use engram_test_tls::{Stream, pki};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dirs(PathBuf);

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-admin-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "export", "secrets"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dirs(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    /// A verifier file for `password`, at test cost.
    fn verifier(&self, name: &str) -> String {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
            .expect("hash");
        let p = self.p(&format!("secrets/{name}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write");
        lit_ref(&p)
    }
    fn export(&self) -> String {
        std::fs::read_to_string(self.p("export/audit.jsonl")).unwrap_or_default()
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

fn lit_ref(p: &Path) -> String {
    format!("'file:{}'", p.display())
}

/// The cast: a security administrator, two key administrators, realm 7's
/// administrator, and a user in each of realms 7 and 8 who can do nothing
/// until someone grants it. The server serves TLS, as a deployment does, and
/// the administrators administer over it with `admin_step_up` off.
fn config(d: &Dirs, extra: &str) -> SecurityConfig {
    config_with(d, "", &pki().tls_section(), extra)
}

/// [`config`] under `profile` and with no `[tls]`, served in the clear: for
/// the tests of what plaintext from loopback may administer, which only the
/// development profile allows (decision D11).
fn plaintext_config(d: &Dirs, profile: &str, extra: &str) -> SecurityConfig {
    config_with(d, &format!("profile = \"{profile}\"\n"), "", extra)
}

/// The configuration file: `head` before its first section, `extra` among
/// its `[auth]` lines, and `tls`, its `[tls]` section or nothing.
fn config_with(d: &Dirs, head: &str, tls: &str, extra: &str) -> SecurityConfig {
    let mut text = format!(
        "{head}[auth]\nadmin_step_up = false\n{extra}\n\
         {tls}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [[namespace]]\nrealm = 8\nnamespace = 1\n",
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        lit(&d.p("export/audit.jsonl")),
    );
    for (who, realms, roles) in [
        ("sec", "[]", "[\"security_admin\"]"),
        ("kate", "[]", "[\"key_admin\"]"),
        ("omar", "[]", "[\"key_admin\"]"),
        ("tad", "[7]", "[\"tenant_admin:7\"]"),
        ("tess", "[8]", "[\"tenant_admin:8\"]"),
        ("alice", "[7]", "[]"),
        ("bob", "[8]", "[]"),
    ] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = {realms}\nroles = {roles}\n",
            d.verifier(who)
        ));
    }
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

/// Each test's server, stopped as its test ends: a test here reads the
/// process's count of the repetitions its trail counted, which a server an
/// earlier test left running counted into too (ledger L-1730).
#[path = "support/served.rs"]
mod served;

use served::{Served, serve_until_dropped};

fn serve(sec: SecurityConfig) -> (Served, Arc<AtRest>) {
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let at_rest = AtRest::new(ring, Arc::new(engram_server::unix_ms));
    let store = Store::with_at_rest(Arc::clone(&at_rest));
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    (serve_until_dropped(move || (store, Realm(7), Namespace(1)), cfg), at_rest)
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

/// The next message: its tag and fields.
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

fn code_of(fields: &[Value]) -> String {
    match fields.first() {
        Some(Value::Map(m)) => match m.get("code") {
            Some(Value::Str(c)) => c.clone(),
            other => panic!("no failure code: {other:?}"),
        },
        other => panic!("not a failure: {other:?}"),
    }
}

fn message_of(fields: &[Value]) -> String {
    match fields.first() {
        Some(Value::Map(m)) => match m.get("message") {
            Some(Value::Str(c)) => c.clone(),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

fn open(addr: SocketAddr) -> Stream {
    open_with(addr, &[])
}

/// A connection whose HELLO carries `hello`: the coordinate it claims.
fn open_with(addr: SocketAddr, hello: &[(&str, Value)]) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(10);
    let sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    greeted(sock, hello)
}

/// `sock` past Bolt's handshake and a HELLO carrying `hello`.
fn greeted<S: Read + Write>(mut sock: S, hello: &[(&str, Value)]) -> S {
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(hello)])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70, "HELLO");
    sock
}

/// LOGON as `who`: the reply's tag, and the connection.
fn try_logon(addr: SocketAddr, who: &str) -> (u8, Vec<Value>, Stream) {
    logon_on(open(addr), who)
}

/// LOGON as `who` on `sock`, a connection past HELLO: the reply's tag, and
/// the connection.
fn logon_on<S: Read + Write>(mut sock: S, who: &str) -> (u8, Vec<Value>, S) {
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    let (tag, f) = read_one(&mut sock);
    (tag, f, sock)
}

fn session(addr: SocketAddr, who: &str) -> Stream {
    let (tag, f, sock) = try_logon(addr, who);
    assert_eq!(tag, 0x70, "{who} logs on: {f:?}");
    sock
}

/// [`session`] over `sock`, a plaintext connection a test of the plaintext
/// policy made itself.
fn plaintext_session(sock: TcpStream, who: &str) -> TcpStream {
    sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let (tag, f, sock) = logon_on(greeted(sock, &[]), who);
    assert_eq!(tag, 0x70, "{who} logs on: {f:?}");
    sock
}

/// RUN + PULL: `Ok(records)` or `Err((code, message))`, the session reset
/// after a failure.
fn run(sock: &mut (impl Read + Write), q: &str) -> Result<Vec<Vec<Value>>, (String, String)> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_one(sock);
    if tag != 0x70 {
        let failure = (code_of(&f), message_of(&f));
        assert_eq!(read_one(sock).0, 0x7E, "PULL after a failure is IGNORED");
        sock.write_all(&msg(0x0F, vec![])).expect("reset");
        assert_eq!(read_one(sock).0, 0x70, "RESET");
        return Err(failure);
    }
    let mut rows = Vec::new();
    loop {
        let (tag, f) = read_one(sock);
        match tag {
            0x71 => rows.push(match f.into_iter().next() {
                Some(Value::List(l)) => l.to_vec(),
                other => panic!("a record that is not a list: {other:?}"),
            }),
            0x70 => return Ok(rows),
            other => panic!("unexpected 0x{other:02X} while pulling {q}"),
        }
    }
}

fn ok(sock: &mut (impl Read + Write), q: &str) -> Vec<Vec<Value>> {
    run(sock, q).unwrap_or_else(|(c, m)| panic!("{q}: {c}: {m}"))
}

fn refused(sock: &mut (impl Read + Write), q: &str) -> (String, String) {
    match run(sock, q) {
        Ok(rows) => panic!("{q} was answered: {rows:?}"),
        Err(e) => e,
    }
}

const FORBIDDEN: &str = "Neo.ClientError.Security.Forbidden";

fn wait_for_export(d: &Dirs, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = d.export();
        if text.contains(needle) {
            return text;
        }
        assert!(Instant::now() < deadline, "no {needle} in the audit export:\n{text}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

// ─── The tests ──────────────────────────────────────────────────────────────

#[test]
fn a_tenants_data_is_granted_by_that_tenant_alone_and_revocation_bites_at_the_next_statement() {
    let d = Dirs::new("grants");
    let (server, _) = serve(config(&d, ""));
    let addr = server.addr;
    let mut sec = session(addr, "sec");
    let mut tad = session(addr, "tad");

    // Alice belongs to realm 7 and holds nothing: she cannot even log on.
    assert_eq!(try_logon(addr, "alice").0, 0x7F);

    // A role of realm 7's, and the grant that gives it realm 7's data.
    ok(&mut tad, "CREATE ROLE analysts FOR REALM 7");
    let (c, m) = refused(&mut sec, "GRANT READ ON REALM 7 TO analysts");
    assert_eq!(c, FORBIDDEN, "the security administrator grants no tenant data: {m}");
    let (c, _) = refused(&mut tad, "GRANT READ ON REALM 8 TO analysts");
    assert_eq!(c, FORBIDDEN, "nor does one tenant's administrator grant another's");
    ok(&mut sec, "CREATE ROLE everywhere");
    let (c, m) = refused(&mut tad, "GRANT READ ON REALM 7 TO everywhere");
    assert_eq!(c, FORBIDDEN, "tenant data goes only to a role of that tenant: {m}");
    ok(&mut tad, "GRANT READ ON REALM 7 TO analysts");
    ok(&mut tad, "GRANT WRITE ON GRAPH 7/1 TO analysts");
    let (c, _) = refused(&mut tad, "GRANT ADMIN ON SERVER TO analysts");
    assert_ne!(c, "", "administration is never a grant");

    // Binding: the tenant administrator binds its own role; nobody binds
    // one to themselves.
    ok(&mut tad, "GRANT ROLE analysts TO USER 'alice'");
    let (c, m) = refused(&mut sec, "GRANT ROLE key_admin TO USER 'sec'");
    assert_eq!(c, FORBIDDEN, "{m}");
    let (c, _) = refused(&mut tad, "GRANT ROLE security_admin TO USER 'alice'");
    assert_eq!(c, FORBIDDEN, "a tenant administrator binds no server role");

    let mut alice = session(addr, "alice");
    ok(&mut alice, "CREATE (:Doc {title: 'q3 plan'})");
    assert_eq!(ok(&mut alice, "MATCH (d:Doc) RETURN d.title"), vec![vec![s("q3 plan")]]);

    // The access review: who can read realm 7.
    let rows = ok(&mut sec, "SHOW PRIVILEGES ON REALM 7");
    assert!(
        rows.iter().any(|r| r[0] == s("analysts")
            && r[1] == s("GRANTED")
            && r[2] == s("READ")
            && r[6] == Value::List(vec![s("local/alice")].into())),
        "{rows:?}"
    );
    // Realm 8's administrator sees none of realm 7's grants.
    let mut tess = session(addr, "tess");
    let (c, _) = refused(&mut tess, "SHOW PRIVILEGES ON REALM 7");
    assert_eq!(c, FORBIDDEN);
    assert!(ok(&mut tess, "SHOW PRIVILEGES").is_empty(), "no grant of realm 8 exists yet");

    // Revocation bites alice's NEXT statement, on the session she already has.
    ok(&mut tad, "REVOKE WRITE ON GRAPH 7/1 FROM analysts");
    let (c, _) = refused(&mut alice, "CREATE (:Doc {title: 'too late'})");
    assert_eq!(c, FORBIDDEN, "the write grant is gone");
    assert_eq!(ok(&mut alice, "MATCH (d:Doc) RETURN count(d)"), vec![vec![Value::Int(1)]]);
    ok(&mut tad, "REVOKE ROLE analysts FROM USER 'alice'");
    let (c, _) = refused(&mut alice, "MATCH (d:Doc) RETURN count(d)");
    assert_eq!(c, FORBIDDEN, "and with the role gone, so is the read");

    // Everything above is on the record, refusals included.
    let text = wait_for_export(&d, "\"command\":\"REVOKE ROLE\"");
    for needle in ["\"command\":\"CREATE ROLE\"", "\"command\":\"GRANT\"", "\"command\":\"GRANT ROLE\"", "\"event\":\"denied\""] {
        assert!(text.contains(needle), "{needle} is not on the record");
    }
}

#[test]
fn a_time_boxed_grant_stops_working_at_its_expiry_and_revoke_sessions_ends_every_session() {
    let d = Dirs::new("expiry");
    let (server, _) = serve(config(&d, ""));
    let addr = server.addr;
    let mut sec = session(addr, "sec");
    let mut tad = session(addr, "tad");
    ok(&mut tad, "CREATE ROLE contractors FOR REALM 7");
    let until = engram_server::admin::format_rfc3339((engram_server::unix_ms() / 1000 + 3) * 1000);
    ok(&mut tad, &format!("GRANT READ ON REALM 7 TO contractors VALID UNTIL '{until}'"));
    let (c, _) = refused(&mut tad, "GRANT READ ON REALM 7 TO contractors VALID UNTIL '2001-01-01T00:00:00Z'");
    assert_eq!(c, "Neo.ClientError.Statement.SemanticError", "an expiry in the past is refused");
    ok(&mut tad, "GRANT ROLE contractors TO USER 'alice'");
    let mut alice = session(addr, "alice");
    ok(&mut alice, "RETURN 1");
    let rows = ok(&mut sec, "SHOW PRIVILEGES FOR ROLE contractors");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][4], s(&until), "the review shows when it stops");

    // Past the expiry, the same session's next statement is refused.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match run(&mut alice, "MATCH (n) RETURN count(n)") {
            Ok(_) => {
                assert!(Instant::now() < deadline, "the grant outlived its expiry");
                std::thread::sleep(Duration::from_millis(250));
            }
            Err((c, _)) => {
                assert_eq!(c, FORBIDDEN);
                break;
            }
        }
    }

    // REVOKE SESSIONS: every session of the subject is refused at its next
    // statement, and a fresh LOGON after it is not.
    ok(&mut tad, "GRANT READ ON REALM 7 TO contractors");
    let mut a1 = session(addr, "alice");
    let mut a2 = session(addr, "alice");
    ok(&mut a1, "RETURN 1");
    let (c, _) = refused(&mut tad, "REVOKE SESSIONS FOR USER 'alice'");
    assert_eq!(c, FORBIDDEN, "revoking sessions is the security administrator's");
    ok(&mut sec, "REVOKE SESSIONS FOR USER 'alice'");
    for a in [&mut a1, &mut a2] {
        let (c, _) = refused(a, "RETURN 1");
        assert_eq!(c, "Neo.ClientError.Security.Unauthorized");
    }
    std::thread::sleep(Duration::from_millis(5));
    let mut again = session(addr, "alice");
    ok(&mut again, "RETURN 1");
    wait_for_export(&d, "\"op\":\"revoke sessions\"");
}

#[test]
fn destroying_a_tenants_keys_waits_for_a_second_key_administrator_and_spares_its_neighbour() {
    let d = Dirs::new("shred");
    let (server, at_rest) = serve(config(&d, ""));
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    let mut tess = session(addr, "tess");
    ok(&mut tad, "CREATE ROLE staff FOR REALM 7");
    ok(&mut tad, "GRANT READ ON REALM 7 TO staff");
    ok(&mut tad, "GRANT WRITE ON REALM 7 TO staff");
    ok(&mut tad, "GRANT ROLE staff TO USER 'alice'");
    ok(&mut tess, "CREATE ROLE staff8 FOR REALM 8");
    ok(&mut tess, "GRANT READ ON REALM 8 TO staff8");
    ok(&mut tess, "GRANT WRITE ON REALM 8 TO staff8");
    ok(&mut tess, "GRANT ROLE staff8 TO USER 'bob'");
    let mut alice = session(addr, "alice");
    let mut bob = session(addr, "bob");
    ok(&mut alice, "CREATE (:Secret {v: 'seven'})");
    ok(&mut bob, "CREATE (:Secret {v: 'eight'})");

    let mut kate = session(addr, "kate");
    let mut omar = session(addr, "omar");
    let mut sec = session(addr, "sec");
    let (c, _) = refused(&mut sec, "DESTROY KEYS FOR REALM 7");
    assert_eq!(c, FORBIDDEN, "keys are the key administrator's");
    let (c, _) = refused(&mut kate, "DESTROY KEYS FOR REALM 0");
    assert_eq!(c, "Neo.ClientError.Statement.SemanticError", "the catalogue's realm is never shredded");

    let rows = ok(&mut kate, "DESTROY KEYS FOR REALM 7");
    assert_eq!(rows[0][1], s("pending"), "one key administrator's word is a request");
    let Value::Str(id) = rows[0][0].clone() else {
        panic!("a request id: {rows:?}");
    };
    // Nothing is destroyed yet.
    assert_eq!(ok(&mut alice, "MATCH (s:Secret) RETURN s.v"), vec![vec![s("seven")]]);
    let (c, _) = refused(&mut kate, "DESTROY KEYS FOR REALM 7");
    assert_eq!(c, "Neo.ClientError.Statement.SemanticError", "one request at a time");
    let listed = ok(&mut omar, "SHOW REQUESTS");
    assert!(listed.iter().any(|r| r[0] == s(&id) && r[2] == s("local/kate")), "{listed:?}");

    let (c, m) = refused(&mut kate, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(c, FORBIDDEN, "the requester cannot approve: {m}");
    let (c, _) = refused(&mut sec, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(c, FORBIDDEN, "nor can someone without the right");
    assert_eq!(ok(&mut alice, "MATCH (s:Secret) RETURN s.v"), vec![vec![s("seven")]]);

    let done = ok(&mut omar, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(done[0][1], s("executed"));
    assert!(at_rest.ring().is_shredded(Realm(7)).expect("asks"), "every generation is destroyed");

    // Realm 7 is gone for everyone — the open session and a new one — and
    // realm 8 is untouched.
    let (c, _) = refused(&mut alice, "MATCH (s:Secret) RETURN s.v");
    assert_eq!(c, FORBIDDEN);
    assert_eq!(try_logon(addr, "alice").0, 0x7F);
    let (c, _) = refused(&mut tad, "GRANT READ ON GRAPH 7/1 TO staff");
    assert_eq!(c, "Neo.ClientError.Statement.SemanticError", "nothing can be granted in it again");
    assert_eq!(ok(&mut bob, "MATCH (s:Secret) RETURN s.v"), vec![vec![s("eight")]]);
    ok(&mut bob, "CREATE (:Secret {v: 'still writing'})");
    let (c, _) = refused(&mut omar, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(c, "Neo.ClientError.Statement.SemanticError", "a request runs once");

    let text = wait_for_export(&d, "\"op\":\"destroy\"");
    assert!(text.contains("\"op\":\"request DESTROY KEYS\""), "the request is on the record");
    assert!(text.contains("\"op\":\"approve DESTROY KEYS\""), "and so is its approval");
    assert!(text.contains("\"key_realm\":7"), "naming the realm");

    // The shred leaves the tenant's audit trail intact: the trail is sealed
    // under the audit key, not the tenant's, so realm 7's records are still
    // written and read after its keys are gone — the refusal alice was just
    // given among them — and the chain verifies with no key at all.
    let text = wait_for_export(&d, "\"subject\":\"alice\"");
    let after = text
        .lines()
        .skip_while(|l| !l.contains("\"op\":\"destroy\""))
        .any(|l| l.contains("\"event\":\"denied\"") && l.contains("\"realm\":7"));
    assert!(after, "no realm 7 record after the shred:\n{text}");
    let (v, _) = engram_audit::verify_file(
        &d.p("audit/audit.wal"),
        &engram_audit::FileBeacons::new(d.p("beacons/beacons")),
    )
    .expect("verify");
    assert!(matches!(v, engram_log::ChainVerify::Intact { .. }), "{v:?}");
}

#[test]
fn a_rotation_by_statement_reaches_a_new_generation_and_old_values_still_read() {
    let d = Dirs::new("rotate");
    let (server, at_rest) = serve(config(&d, ""));
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    ok(&mut tad, "CREATE ROLE staff FOR REALM 7");
    ok(&mut tad, "GRANT READ ON REALM 7 TO staff");
    ok(&mut tad, "GRANT WRITE ON REALM 7 TO staff");
    ok(&mut tad, "GRANT ROLE staff TO USER 'alice'");
    let mut alice = session(addr, "alice");
    ok(&mut alice, "CREATE (:Before {v: 1})");
    let before = at_rest.ring().current_epoch(Realm(7)).expect("a key");
    let mut kate = session(addr, "kate");
    let (c, _) = refused(&mut tad, "ROTATE KEYS FOR REALM 7");
    assert_eq!(c, FORBIDDEN, "a tenant administrator does not hold its keys");
    let rows = ok(&mut kate, "ROTATE KEYS FOR REALM 7");
    let after = at_rest.ring().current_epoch(Realm(7)).expect("a key");
    assert!(after.0 > before.0);
    assert_eq!(rows[0][1], Value::Int(i64::from(after.0)));
    ok(&mut alice, "CREATE (:After {v: 2})");
    assert_eq!(
        ok(&mut alice, "MATCH (n) RETURN labels(n)[0] AS l ORDER BY l"),
        vec![vec![s("After")], vec![s("Before")]]
    );
    wait_for_export(&d, "\"op\":\"rotate\"");
}

#[test]
fn with_dual_control_off_one_key_administrator_shreds_and_the_boot_says_it_is_weakened() {
    let d = Dirs::new("single");
    let sec = config(&d, "dual_control = false");
    let weakened = sec.weakened("127.0.0.1:7687".parse().expect("addr"));
    assert!(weakened.iter().any(|w| w.contains("dual_control")), "{weakened:?}");
    assert!(weakened.iter().any(|w| w.contains("admin_step_up")), "{weakened:?}");
    let (server, at_rest) = serve(sec);
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    ok(&mut tad, "CREATE ROLE staff FOR REALM 7");
    ok(&mut tad, "GRANT WRITE ON REALM 7 TO staff");
    ok(&mut tad, "GRANT READ ON REALM 7 TO staff");
    ok(&mut tad, "GRANT ROLE staff TO USER 'alice'");
    let mut alice = session(addr, "alice");
    ok(&mut alice, "CREATE (:X)");
    let mut kate = session(addr, "kate");
    let rows = ok(&mut kate, "DESTROY KEYS FOR REALM 7");
    assert_eq!(rows[0][0], Value::Int(7));
    assert!(at_rest.ring().is_shredded(Realm(7)).expect("asks"));
}

/// A server over a PAGED directory with its WAL, sealing at rest, whose
/// maintenance ticks fast: the shape whose sidecars a shred must remove.
fn serve_paged(sec: SecurityConfig, data: &Path) -> (Served, Store) {
    let (served, store, _) = serve_paged_keyed(sec, data);
    (served, store)
}

/// [`serve_paged`], and the store's keys.
fn serve_paged_keyed(sec: SecurityConfig, data: &Path) -> (Served, Store, Arc<AtRest>) {
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let at_rest = AtRest::new(ring, Arc::new(engram_server::unix_ms));
    let (store, cache) =
        Store::open_paged_dir_with_wal_with(data, 4 << 20, &data.join("engram.wal"), Some(Arc::clone(&at_rest)))
            .expect("open paged");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        seal_after_versions: 64,
        compact_after_segments: 2,
        paged_dir: Some(data.to_path_buf()),
        paged_spill_cache: Some(cache),
        maintenance_tick: Duration::from_millis(150),
        // The test's volume is whatever it is.
        backup_reserve_mb: Some(0),
        ..ServerConfig::default()
    };
    let served = store.clone();
    (serve_until_dropped(move || (served, Realm(7), Namespace(1)), cfg), store, at_rest)
}

/// `BACKUP STORE` and `SHOW BACKUP` over the wire (ledger L-2180): the server
/// administrator backs up a paged server's store while it serves, sealed at
/// rest as the store is; no other administrator may; the start and the end
/// are on the audit trail naming the directory; and the backup verifies, and
/// restores, under the store's keys.
#[test]
fn the_server_administrator_backs_up_a_paged_store_by_statement_while_it_serves() {
    let d = Dirs::new("backup-store");
    let data = d.p("data");
    std::fs::create_dir_all(&data).expect("data dir");
    let sam = format!(
        "[[auth.local]]
subject = \"sam\"
verifier = {}
realms = []
roles = [\"server_admin\"]
",
        d.verifier("sam")
    );
    let (server, _store, at_rest) = serve_paged_keyed(config(&d, &format!("dual_control = false
{sam}")), &data);
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    ok(&mut tad, "CREATE ROLE staff7 FOR REALM 7");
    ok(&mut tad, "GRANT WRITE ON REALM 7 TO staff7");
    ok(&mut tad, "GRANT READ ON REALM 7 TO staff7");
    ok(&mut tad, "GRANT ROLE staff7 TO USER 'alice'");
    let mut alice = session(addr, "alice");
    ok(&mut alice, "UNWIND range(0, 499) AS i CREATE (:Kept {v: i})");

    let dest = d.p("backups/first");
    // Forward slashes: a Cypher string takes a backslash as an escape, and
    // Windows takes either.
    let named = dest.display().to_string().replace('\\', "/");
    let statement = format!("BACKUP STORE TO '{named}'");
    let mut sec = session(addr, "sec");
    let (code, _) = refused(&mut sec, &statement);
    assert_eq!(code, FORBIDDEN, "a security administrator may not back up the store");
    let (code, _) = refused(&mut tad, &statement);
    assert_eq!(code, FORBIDDEN, "nor a tenant's administrator");
    assert!(!dest.exists(), "nothing was written for a refused statement");

    let mut sam = session(addr, "sam");
    let rows = ok(&mut sam, &statement);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][1], s("started"));
    assert_eq!(rows[0][2], Value::Bool(true), "the store seals at rest, and so does its backup");
    let mut last = Vec::new();
    wait_until("the backup to end", Duration::from_secs(60), || {
        last = ok(&mut sam, "SHOW BACKUP");
        last.len() == 1 && last[0][1] != s("running")
    });
    assert_eq!(last[0][0], s(&named));
    assert_eq!(last[0][1], s("finished"), "the backup finished: {last:?}");
    assert_eq!(last[0][4], Value::Bool(true));
    assert!(matches!(last[0][5], Value::Int(n) if n >= 0));
    assert_eq!(last[0][8], Value::Null, "no error");
    let (code, _) = refused(&mut sec, "SHOW BACKUP");
    assert_eq!(code, FORBIDDEN, "SHOW BACKUP is the server administrator's too");

    wait_for_export(&d, "backup started");
    let trail = wait_for_export(&d, "backup finished");
    let finished = trail.lines().find(|l| l.contains("backup finished")).expect("the end's record");
    assert!(finished.contains("backups") && finished.contains("first"), "the record names the directory: {finished}");
    assert!(!trail.contains("backup started, in the clear"), "a sealed store's backup is not said to be in the clear");

    engram_server::paged_backup::verify_paged_backup(&dest, Some(&at_rest)).expect("the backup verifies under the keys");
    let restored = d.p("restored");
    let report = engram_server::paged_backup::restore_paged(&dest, &restored, Some(Arc::clone(&at_rest)), None)
        .expect("and restores under them");
    assert!(report.entries > 0 || report.segments > 0, "the restore holds the writes: {report:?}");
}

/// Every file in `dir` named for `realm`'s graphs: a range-index, derived or
/// retrieval sidecar.
fn sidecars_of(dir: &Path, realm: u32) -> Vec<String> {
    let hex = format!("{realm:08x}");
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .expect("read dir")
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter(|n| {
            ["idx-", "derived-", "vec-", "rvec-"]
                .iter()
                .any(|k| n.strip_prefix(k).is_some_and(|rest| rest.starts_with(&hex)))
        })
        .collect();
    v.sort();
    v
}

/// [`sidecars_of`] without the temporaries a sidecar's write takes until it
/// is renamed into place (`.idxtmp`, `.dsctmp`, `.egrxtmp…`): the files a
/// restart reads. A temporary of a running server's maintenance pass may be
/// renamed away the moment after it is listed, and is there before its file
/// is, so what a test waits for, saves to put back, or compares across a
/// restart is these.
fn finished_sidecars_of(dir: &Path, realm: u32) -> Vec<String> {
    sidecars_of(dir, realm)
        .into_iter()
        .filter(|n| [".idx", ".dsc", ".egrx"].iter().any(|ext| n.ends_with(ext)))
        .collect()
}

fn wait_until(what: &str, within: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + within;
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen within {within:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Every file in `dir` whose bytes hold any of `needles`.
fn files_holding(dir: &Path, needles: &[Vec<u8>]) -> Vec<String> {
    let mut hits: Vec<String> = std::fs::read_dir(dir)
        .expect("read dir")
        .flatten()
        .filter(|e| e.path().is_file())
        .filter(|e| std::fs::read(e.path()).is_ok_and(|b| needles.iter().any(|n| contains(&b, n))))
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .collect();
    hits.sort();
    hits
}

/// `f` under graph 7/1's own key view: once the server's boot completes its store refuses a read with no
/// key view, a test's as much as a forgotten thread's.
fn in_graph_7<R>(f: impl FnOnce() -> R) -> R {
    engram_store::with_key_view(engram_store::MaintenanceView::graph(Realm(7), Namespace(1)), f)
}

/// Realm 7's graph's row prefix of `kind`.
fn realm_7(kind: Kind, partition: u32) -> KeyPrefix {
    KeyPrefix {
        realm: Realm(7),
        namespace: Namespace(1),
        kind,
        partition: Partition(partition),
    }
}

/// A shred over the wire, on a paged server (remediation plan L10): the
/// realm's sidecars leave the directory with its keys, its rows are queued
/// for compaction to drop and the purge of their history runs — after it no
/// segment and no log file holds a row key of the realm, and no scan finds
/// one — and its neighbour keeps every file and every answer.
#[test]
fn a_shred_on_a_paged_server_takes_its_realms_sidecars_and_queues_its_rows_to_go() {
    let d = Dirs::new("shred-paged");
    let data = d.p("data");
    std::fs::create_dir_all(&data).expect("data dir");
    let (server, store) = serve_paged(config(&d, "dual_control = false"), &data);
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    let mut tess = session(addr, "tess");
    for (admin, realm, user) in [(&mut tad, 7, "alice"), (&mut tess, 8, "bob")] {
        ok(admin, &format!("CREATE ROLE staff{realm} FOR REALM {realm}"));
        ok(admin, &format!("GRANT READ ON REALM {realm} TO staff{realm}"));
        ok(admin, &format!("GRANT WRITE ON REALM {realm} TO staff{realm}"));
        ok(admin, &format!("GRANT SCHEMA ON REALM {realm} TO staff{realm}"));
        ok(admin, &format!("GRANT ROLE staff{realm} TO USER '{user}'"));
    }
    let mut alice = session(addr, "alice");
    let mut bob = session(addr, "bob");
    for c in [&mut alice, &mut bob] {
        ok(c, "CREATE INDEX secret_v FOR (n:Secret) ON (n.v)");
        ok(c, "UNWIND range(0, 199) AS i CREATE (:Secret {v: i})");
        ok(c, "MATCH (n:Secret) WHERE n.v > 10 RETURN count(n)");
    }
    // A write left in the tail: the maintenance pass persists each graph's
    // range index once the tail holds still across a tick.
    ok(&mut bob, "CREATE (:Other {x: 1})");
    wait_until("both realms' range-index sidecars on disk", Duration::from_secs(30), || {
        finished_sidecars_of(&data, 7).iter().any(|f| f.starts_with("idx-"))
            && finished_sidecars_of(&data, 8).iter().any(|f| f.starts_with("idx-"))
    });
    // Realm 7's row keys, which no file holds by accident: its graph's node
    // records, and a row planted under a key of its own.
    let nodes = realm_7(Kind::NODE, 0);
    let mut row_keys: Vec<Vec<u8>> = Vec::new();
    in_graph_7(|| {
        store.for_each_key_span(&nodes, &[], u64::MAX, &mut |body| {
            let mut k = Vec::new();
            nodes.encode_into(&mut k);
            k.extend_from_slice(body);
            row_keys.push(k);
            true
        })
    });
    assert_eq!(row_keys.len(), 200, "the premise: realm 7's node records");
    let planted = realm_7(Kind::KV, 4242);
    let marker = format!("SHRED-PURGE-MARKER-{}", std::process::id()).into_bytes();
    in_graph_7(|| store.put(&planted, &marker, StoredValue::Plain(b"planted".to_vec()))).expect("plant a row in realm 7");
    row_keys.push(marker.clone());
    // The control: the maintenance pass seals and spills the row, and
    // leaves realm 7's rows in segment files: the base, and a young segment
    // above it where the planted row was sealed after the base was written
    // (ledger L-2143). The purge below must take them from both.
    wait_until("realm 7's row keys in a segment file", Duration::from_secs(30), || {
        store.resident_segment_count() == 0
            && store.tail_versions() == 0
            && files_holding(&data, std::slice::from_ref(&marker)).iter().any(|f| f.ends_with(".seg"))
    });
    assert!(
        files_holding(&data, &row_keys[..1]).iter().any(|f| f.ends_with(".seg")),
        "the control: the scan finds a node record's key in a segment"
    );

    let mut kate = session(addr, "kate");
    ok(&mut kate, "DESTROY KEYS FOR REALM 7");
    assert_eq!(sidecars_of(&data, 7), Vec::<String>::new(), "a sidecar of the shredded realm is still on disk");
    assert!(store.realms_dropped().contains(&Realm(7)), "its rows are queued for compaction to drop");
    // The purge the shred asked for, on this server's own files: no segment
    // and no log file holds a row key of the realm, and no scan finds one.
    wait_until("the purge of the shredded realm's rows from every file", Duration::from_secs(30), || {
        files_holding(&data, &row_keys).is_empty()
    });
    assert!(in_graph_7(|| store.scan_body_prefix(&nodes, b"")).is_empty(), "a node record of the shredded realm is still served");
    assert!(in_graph_7(|| store.scan_body_prefix(&planted, b"")).is_empty(), "the planted row is still served");
    assert!(finished_sidecars_of(&data, 8).iter().any(|f| f.starts_with("idx-")), "the neighbour's sidecar stays");
    assert_eq!(
        ok(&mut bob, "MATCH (n:Secret) WHERE n.v > 10 RETURN count(n)"),
        vec![vec![Value::Int(189)]],
        "the neighbour answers as before"
    );
    let (c, _) = refused(&mut alice, "MATCH (n:Secret) RETURN count(n)");
    assert_eq!(c, FORBIDDEN, "the shredded realm is refused");
}

// ─── What a start removes (remediation plan L10, the #28 review's minor 6) ──

/// A paged server over `data` as [`serve_paged`] makes one, booted through a
/// [`Host`] so the test can stop it and start another on the same directory.
fn host_paged(sec: SecurityConfig, data: &Path) -> (Host, ServerHandle, SocketAddr) {
    host_paged_opts(sec, data, engram_store::PagedLogOpen::default())
}

/// [`host_paged`], its store opened as `opts` says.
fn host_paged_opts(
    sec: SecurityConfig,
    data: &Path,
    opts: engram_store::PagedLogOpen,
) -> (Host, ServerHandle, SocketAddr) {
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let at_rest = AtRest::new(ring, Arc::new(engram_server::unix_ms));
    let (store, cache) =
        Store::open_paged_dir_with_wal_opts(data, 4 << 20, &data.join("engram.wal"), Some(at_rest), opts)
            .expect("open paged");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        seal_after_versions: 64,
        compact_after_segments: 2,
        paged_dir: Some(data.to_path_buf()),
        paged_spill_cache: Some(cache),
        maintenance_tick: Duration::from_millis(150),
        ..ServerConfig::default()
    };
    let host = Host::start(
        move || (store, Realm(7), Namespace(1)),
        cfg,
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the server boots");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve");
    (host, handle, addr)
}

fn stop(host: Host, handle: ServerHandle) {
    handle.shutdown(Duration::from_secs(10));
    let report = host.shutdown(Duration::from_secs(10));
    assert!(report.still_running.is_empty(), "{report:?}");
}

/// A paged server whose log is lost (ledger L-2188): its store is refused at
/// the open, by name, and nothing serves; started with `--accept-lost-log`,
/// the segments are taken alone and the acceptance is a privileged record on
/// the audit trail, naming what was lost, before anything is served.
#[test]
fn a_lost_log_is_taken_only_by_name_and_on_the_record() {
    let d = Dirs::new("lost-log");
    let data = d.p("data");
    std::fs::create_dir_all(&data).expect("data dir");
    let (host, handle, addr) = host_paged(config(&d, "dual_control = false"), &data);
    let mut tad = session(addr, "tad");
    ok(&mut tad, "CREATE ROLE staff7 FOR REALM 7");
    ok(&mut tad, "GRANT WRITE ON REALM 7 TO staff7");
    ok(&mut tad, "GRANT READ ON REALM 7 TO staff7");
    ok(&mut tad, "GRANT ROLE staff7 TO USER 'alice'");
    let mut alice = session(addr, "alice");
    ok(&mut alice, "UNWIND range(0, 199) AS i CREATE (:Kept {v: i})");
    drop(alice);
    drop(tad);
    stop(host, handle);
    std::fs::remove_file(data.join("engram.wal")).expect("the log lost");

    let sec = config(&d, "dual_control = false");
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let at_rest = AtRest::new(ring, Arc::new(engram_server::unix_ms));
    match Store::open_paged_dir_with_wal_with(&data, 4 << 20, &data.join("engram.wal"), Some(at_rest)) {
        Err(e @ engram_store::OpenPagedWalError::LogNotTheSegments(_)) => {
            assert!(e.to_string().contains("--accept-lost-log"), "the refusal names the way out: {e}");
        }
        Err(e) => panic!("refused for another reason: {e}"),
        Ok(_) => panic!("a paged store opened over no log"),
    }
    assert!(!data.join("engram.wal").exists(), "a refused open makes no log");

    let (host, handle, addr) = host_paged_opts(
        config(&d, "dual_control = false"),
        &data,
        engram_store::PagedLogOpen { accept_lost_log: true },
    );
    let trail = wait_for_export(&d, "lost log accepted");
    let line = trail.lines().find(|l| l.contains("lost log accepted")).expect("the record");
    assert!(line.contains("segments taken alone") && line.contains("lost"), "{line}");
    let mut security = session(addr, "sec");
    ok(&mut security, "SHOW LEGAL HOLDS");
    drop(security);
    stop(host, handle);
}

/// Realms 7 and 8, each with a range index and a vector index whose sidecars
/// the maintenance pass has written, on a server over `data`.
fn two_tenants_with_sidecars(addr: SocketAddr, data: &Path) {
    let mut tad = session(addr, "tad");
    let mut tess = session(addr, "tess");
    for (admin, realm, user) in [(&mut tad, 7, "alice"), (&mut tess, 8, "bob")] {
        ok(admin, &format!("CREATE ROLE staff{realm} FOR REALM {realm}"));
        ok(admin, &format!("GRANT READ ON REALM {realm} TO staff{realm}"));
        ok(admin, &format!("GRANT WRITE ON REALM {realm} TO staff{realm}"));
        ok(admin, &format!("GRANT SCHEMA ON REALM {realm} TO staff{realm}"));
        ok(admin, &format!("GRANT ROLE staff{realm} TO USER '{user}'"));
    }
    for who in ["alice", "bob"] {
        let mut c = session(addr, who);
        ok(&mut c, "CREATE INDEX secret_v FOR (n:Secret) ON (n.v)");
        ok(&mut c, "CREATE VECTOR INDEX emb FOR (d:Doc) ON d.e");
        ok(&mut c, "UNWIND range(0, 199) AS i CREATE (:Secret {v: i})");
        ok(&mut c, "UNWIND range(0, 39) AS i CREATE (:Doc {i: i, e: [toFloat(i % 7), toFloat(i % 5), 1.0, toFloat(i % 3)]})");
        ok(&mut c, "MATCH (n:Secret) WHERE n.v > 10 RETURN count(n)");
        ok(&mut c, "CALL db.index.vector.queryNodes('emb', 3, [1.0, 2.0, 1.0, 0.0]) YIELD node RETURN count(node)");
    }
    // A write left in the tail: the maintenance pass persists each graph's
    // range and vector indexes once the tail holds still across a tick.
    ok(&mut session(addr, "bob"), "CREATE (:Other {x: 1})");
    wait_until("both realms' range-index and vector sidecars on disk", Duration::from_secs(30), || {
        [7, 8].iter().all(|r| {
            let files = finished_sidecars_of(data, *r);
            files.iter().any(|f| f.starts_with("idx-")) && files.iter().any(|f| f.starts_with("vec-"))
        })
    });
}

/// That a restart's boot kept every one of `realm`'s sidecars in `kept`,
/// read once the server before it had stopped: any of them gone fails,
/// exactly. A file of the realm's whose bytes differ, or that was not there
/// before, is held only to have been written since the restart began, at
/// `restarted`: the restarted server's maintenance writes such files, and
/// this does not tell its writes from any the boot made. Read
/// before the stop, a maintenance persist or a compaction that landed after
/// the read and before the stop left the realm a file the premise had not
/// seen, and the boot was blamed for it (ledger L-1739).
fn kept_through_the_boot(data: &Path, realm: u32, kept: &[(String, Vec<u8>)], restarted: SystemTime) {
    let written_since = |f: &str| {
        std::fs::metadata(data.join(f)).and_then(|m| m.modified()).is_ok_and(|at| at >= restarted)
    };
    let now = finished_sidecars_of(data, realm);
    for (f, bytes) in kept {
        assert!(now.contains(f), "the boot removed realm {realm}'s sidecar {f}, of an index still declared: {now:?}");
        let same = std::fs::read(data.join(f)).is_ok_and(|b| b == *bytes);
        assert!(
            same || written_since(f),
            "realm {realm}'s sidecar {f} changed across the restart, and not by the restarted server's maintenance"
        );
    }
    for f in now.iter().filter(|f| !kept.iter().any(|(k, _)| k == *f)) {
        assert!(
            written_since(f),
            "realm {realm} gained a sidecar {f} across the restart that the restarted server did not write: {now:?}"
        );
    }
}

/// Every finished sidecar of `realm` in `data`, with its bytes.
fn saved(data: &Path, realm: u32) -> Vec<(String, Vec<u8>)> {
    finished_sidecars_of(data, realm)
        .into_iter()
        .map(|f| {
            let bytes = std::fs::read(data.join(&f)).expect("read a sidecar");
            (f, bytes)
        })
        .collect()
}

/// What the tests save of a realm's sidecars, and compare across a restart,
/// are its finished files: never a temporary a sidecar's write renames into
/// place, which the 150 ms maintenance tick may write or rename away between
/// the listing and the read. One listed and then gone failed the restart
/// tests under load with "read a sidecar: NotFound" (ledger L-1428).
#[test]
fn a_saved_sidecar_is_a_finished_file_never_a_temporary_a_write_renames_away() {
    let d = Dirs::new("sidecar-names");
    let data = d.p("data");
    std::fs::create_dir_all(&data).expect("data dir");
    let finished = [
        "derived-0000000700000001.dsc",
        "idx-0000000700000001-v.idx",
        "vec-0000000700000001-00000000000000ab.egrx",
    ];
    // The names a write of each takes until it is renamed into place.
    let temporaries = [
        "derived-0000000700000001.dsctmp",
        "idx-0000000700000001-v.idxtmp",
        "vec-0000000700000001-00000000000000ab.egrxtmp4242-0",
    ];
    for f in finished.iter().chain(&temporaries) {
        std::fs::write(data.join(f), b"sidecar").expect("write");
    }
    let names: Vec<String> = saved(&data, 7).into_iter().map(|(f, _)| f).collect();
    assert_eq!(
        names, finished,
        "the sidecars a test saves take a temporary a maintenance write renames away"
    );
}

/// A crash between a `DROP INDEX`'s catalogue change and its unlink leaves
/// the dropped index's sidecars on disk; the next start removes them before
/// it serves a statement — the server's own boot, not a sweep a test calls
/// by hand — and keeps every file of the indexes still declared (the #28
/// review, minor 6). The graph is realm 8's, which is not the coordinate a
/// start warms: only the boot's pass over every graph a file names reaches it.
#[test]
fn a_restart_removes_the_sidecars_a_crash_left_of_a_dropped_index() {
    let d = Dirs::new("boot-sweep");
    let data = d.p("data");
    std::fs::create_dir_all(&data).expect("data dir");
    let (host, handle, addr) = host_paged(config(&d, "dual_control = false"), &data);
    two_tenants_with_sidecars(addr, &data);
    let left = saved(&data, 8);
    let mut bob = session(addr, "bob");
    ok(&mut bob, "DROP INDEX secret_v");
    ok(&mut bob, "DROP INDEX emb");
    let after_drop = sidecars_of(&data, 8);
    assert!(
        !after_drop.iter().any(|f| f.starts_with("idx-") || f.starts_with("vec-")),
        "the premise: DROP INDEX removed the dropped indexes' sidecars: {after_drop:?}"
    );
    drop(bob);
    stop(host, handle);
    // What the restart finds of the neighbour's, once nothing writes there.
    let kept = saved(&data, 7);

    // As a crash between the catalogue's change and the unlink leaves them.
    let restarted = SystemTime::now();
    let restored: Vec<&String> = left
        .iter()
        .filter(|(f, _)| f.starts_with("idx-") || f.starts_with("vec-"))
        .map(|(f, bytes)| {
            std::fs::write(data.join(f), bytes).expect("as the crash left it");
            f
        })
        .collect();
    assert_eq!(restored.len(), 2, "the premise: a range and a vector sidecar: {restored:?}");
    let (host, handle, _) = host_paged(config(&d, "dual_control = false"), &data);
    // Before any statement: the boot alone.
    let files = sidecars_of(&data, 8);
    assert!(
        !files.iter().any(|f| f.starts_with("idx-") || f.starts_with("vec-")),
        "a sidecar of a dropped index survived the restart: {files:?}"
    );
    // The neighbour's sidecars are its declared indexes': kept.
    kept_through_the_boot(&data, 7, &kept, restarted);
    stop(host, handle);
}

/// A crash after a shred destroyed the realm's keys and before its
/// completion removed its files leaves its sidecars on disk; the next start
/// removes every one of them before it serves a statement, and keeps the
/// neighbour's (remediation plan L10).
#[test]
fn a_restart_removes_the_sidecars_a_crash_left_of_a_shredded_realm() {
    let d = Dirs::new("boot-shred");
    let data = d.p("data");
    std::fs::create_dir_all(&data).expect("data dir");
    let (host, handle, addr) = host_paged(config(&d, "dual_control = false"), &data);
    two_tenants_with_sidecars(addr, &data);
    let left = saved(&data, 7);
    ok(&mut session(addr, "kate"), "DESTROY KEYS FOR REALM 7");
    assert_eq!(sidecars_of(&data, 7), Vec::<String>::new(), "the premise: the shred removed the realm's sidecars");
    stop(host, handle);
    // What the restart finds of the neighbour's, once nothing writes there.
    let kept = saved(&data, 8);

    // As a crash between the keys and the files leaves them.
    let restarted = SystemTime::now();
    for (f, bytes) in &left {
        std::fs::write(data.join(f), bytes).expect("as the crash left it");
    }
    let (host, handle, _) = host_paged(config(&d, "dual_control = false"), &data);
    assert_eq!(
        sidecars_of(&data, 7),
        Vec::<String>::new(),
        "a sidecar of the shredded realm survived the restart"
    );
    kept_through_the_boot(&data, 8, &kept, restarted);
    stop(host, handle);
}

// ─── Role names are scoped to their realm (M15, decision D12) ──────────────

/// A local account of realm 7 holding `roles` by name, as a single sign-on
/// token of an organisation bound to realm 7 holds `reader:7`.
fn account_of_realm_7(d: &Dirs, who: &str, roles: &str) -> String {
    format!(
        "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = [7]\nroles = {roles}\n",
        d.verifier(who)
    )
}

#[test]
fn a_tenant_cannot_squat_another_realms_role_name() {
    let d = Dirs::new("squat");
    let (server, _) = serve(config(&d, &account_of_realm_7(&d, "rita", "[\"reader:7\"]")));
    let addr = server.addr;
    let mut tess = session(addr, "tess");
    let mut tad = session(addr, "tad");

    // Realm 8's administrator declares, first, the name realm 7's single
    // sign-on role takes, and gives it realm 8's data.
    ok(&mut tess, "CREATE ROLE `reader:7` FOR REALM 8");
    ok(&mut tess, "GRANT READ ON REALM 8 TO `reader:7`");
    // Realm 7's administrator declares its own role of that name all the
    // same: the two are two roles.
    ok(&mut tad, "CREATE ROLE `reader:7` FOR REALM 7");
    ok(&mut tad, "GRANT READ ON REALM 7 TO `reader:7`");
    ok(&mut tad, "GRANT WRITE ON REALM 7 TO `reader:7`");

    // What realm 7's members hold by that name is realm 7's role: by their
    // account, as a token confers it, and by a binding realm 7 made.
    let mut rita = session(addr, "rita");
    ok(&mut rita, "CREATE (:Doc {v: 'seven'})");
    assert_eq!(ok(&mut rita, "MATCH (d:Doc) RETURN d.v"), vec![vec![s("seven")]]);
    ok(&mut tad, "GRANT ROLE `reader:7` TO USER 'alice'");
    let mut alice = session(addr, "alice");
    assert_eq!(ok(&mut alice, "MATCH (d:Doc) RETURN d.v"), vec![vec![s("seven")]]);
    // Realm 8's role of the name is realm 8's, bound by realm 8.
    ok(&mut tess, "GRANT ROLE `reader:7` TO USER 'bob'");
    let mut bob = session(addr, "bob");
    assert_eq!(ok(&mut bob, "MATCH (d:Doc) RETURN count(d)"), vec![vec![Value::Int(0)]]);

    // Each administrator lists its own realm's role, and not the other's.
    let listed = |sock: &mut Stream| {
        ok(sock, "SHOW ROLES")
            .into_iter()
            .filter(|r| r[0] == s("reader:7"))
            .map(|r| r[1].clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(listed(&mut tad), vec![Value::Int(7)]);
    assert_eq!(listed(&mut tess), vec![Value::Int(8)]);
    // The review of realm 7 names what confers realm 7's role, and realm 8's
    // grant is not realm 7's to see.
    let review = ok(&mut tad, "SHOW PRIVILEGES FOR ROLE `reader:7`");
    assert!(review.iter().all(|r| r[3] == s("realm 7")), "{review:?}");
    assert!(
        review.iter().any(|r| r[6] == Value::List(vec![s("local/alice")].into())),
        "the binding: {review:?}"
    );
    assert!(
        review
            .iter()
            .any(|r| matches!(&r[9], Value::List(l) if l.contains(&s("account local/rita")))),
        "the account that confers it by name: {review:?}"
    );
    let review = ok(&mut tess, "SHOW PRIVILEGES FOR ROLE `reader:7`");
    // Realm 8's own grant is listed, so the checks below are of a review
    // that holds something.
    assert!(
        review.iter().any(|r| r[0] == s("reader:7") && r[2] == s("READ") && r[3] == s("realm 8")),
        "realm 8's own grant is listed: {review:?}"
    );
    assert!(review.iter().all(|r| r[3] == s("realm 8")), "{review:?}");
    assert!(
        review.iter().all(|r| matches!(&r[9], Value::List(l) if l.is_empty())),
        "rita holds realm 7's name, not realm 8's role: {review:?}"
    );

    // A security administrator sees both, and names the realm of the one it
    // drops.
    let mut sec = session(addr, "sec");
    let mut both = listed(&mut sec);
    both.sort_by_key(|v| format!("{v:?}"));
    assert_eq!(both, vec![Value::Int(7), Value::Int(8)]);
    let (c, m) = refused(&mut sec, "DROP ROLE `reader:7`");
    assert_eq!(c, "Neo.ClientError.Statement.SemanticError");
    assert!(m.contains("FOR REALM"), "an ambiguous name is refused, saying how to name one: {m}");
    ok(&mut sec, "DROP ROLE `reader:7` FOR REALM 8");
    // Realm 7's role, its grants and its holders are untouched.
    assert_eq!(listed(&mut tad), vec![Value::Int(7)]);
    assert_eq!(ok(&mut rita, "MATCH (d:Doc) RETURN d.v"), vec![vec![s("seven")]]);
    assert_eq!(ok(&mut alice, "MATCH (d:Doc) RETURN d.v"), vec![vec![s("seven")]]);
    let (c, _) = refused(&mut bob, "MATCH (d:Doc) RETURN count(d)");
    assert_eq!(c, FORBIDDEN, "realm 8's role went with its grant");
}

#[test]
fn drop_role_reveals_no_other_realms_roles() {
    let d = Dirs::new("reveal");
    let (server, _) = serve(config(&d, ""));
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    ok(&mut tad, "CREATE ROLE secret_project FOR REALM 7");

    // Realm 8's administrator is told the same of realm 7's role as of a
    // role nobody declared, whatever it asks.
    let mut tess = session(addr, "tess");
    for (asked, of) in [
        ("DROP ROLE {}", "a drop"),
        ("DROP ROLE {} IF EXISTS", "a drop if it exists"),
        ("GRANT ROLE {} TO USER 'bob'", "a binding"),
        ("REVOKE ROLE {} FROM USER 'bob'", "an unbinding"),
        ("GRANT READ ON REALM 8 TO {}", "a grant"),
        ("REVOKE READ ON REALM 8 FROM {}", "a revoke"),
        ("SHOW PRIVILEGES FOR ROLE {}", "a review"),
    ] {
        let mut told = |name: &str| run(&mut tess, &asked.replace("{}", name)).map_err(|(c, m)| (c, m.replace(name, "NAME")));
        let exists = told("secret_project");
        let nobody = told("no_such_role");
        assert_eq!(exists, nobody, "{of}: realm 8 told realm 7's role apart from no role");
    }
    // A session with no right over roles is refused before anything is
    // looked up, so the answer is the same again.
    let mut kate = session(addr, "kate");
    for asked in ["DROP ROLE {}", "DROP ROLE {} IF EXISTS", "GRANT ROLE {} TO USER 'bob'", "GRANT READ ON REALM 7 TO {}"] {
        for name in ["secret_project", "no_such_role"] {
            let (c, _) = refused(&mut kate, &asked.replace("{}", name));
            assert_eq!(c, FORBIDDEN, "{asked} of {name}: not permitted comes before not found");
        }
    }
    // And the role is still realm 7's.
    assert!(ok(&mut tad, "SHOW ROLES").iter().any(|r| r[0] == s("secret_project") && r[1] == Value::Int(7)));
}

// ─── Records are filed under the realm acted in (M32) ──────────────────────

/// A principal of realms 7 and 8 files what it does under the realm it acted
/// in — the one its session is bound to, or the one an administrative
/// statement names — never the first of its realms (remediation plan M32):
/// realm 8's retention and holds keep what was done in realm 8, under realm
/// 8's pseudonym for the principal.
#[test]
fn a_multi_realm_principal_is_audited_under_the_realm_it_acted_in() {
    let d = Dirs::new("realms");
    let accounts = format!(
        "[[auth.local]]\nsubject = \"mia\"\nverifier = {}\nrealms = [7, 8]\nroles = []\n\
         [[auth.local]]\nsubject = \"tim\"\nverifier = {}\nrealms = [7, 8]\nroles = [\"tenant_admin:8\"]\n",
        d.verifier("mia"),
        d.verifier("tim"),
    );
    let (server, _) = serve(config(&d, &accounts));
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    ok(&mut tad, "CREATE ROLE readers FOR REALM 7");
    ok(&mut tad, "GRANT READ ON REALM 7 TO readers");
    ok(&mut tad, "GRANT ROLE readers TO USER 'mia'");
    let mut tess = session(addr, "tess");
    ok(&mut tess, "CREATE ROLE readers FOR REALM 8");
    ok(&mut tess, "GRANT READ ON REALM 8 TO readers");
    ok(&mut tess, "GRANT ROLE readers TO USER 'mia'");

    // Mia, bound to realm 8, reads there and is refused a write.
    let mut mia = open_with(addr, &[("realm", Value::Int(8)), ("namespace", Value::Int(1))]);
    mia.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s("mia")), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    let (tag, f) = read_one(&mut mia);
    assert_eq!(tag, 0x70, "mia logs on to realm 8: {f:?}");
    ok(&mut mia, "MATCH (n) RETURN count(n)");
    let (c, _) = refused(&mut mia, "CREATE (:Note)");
    assert_eq!(c, FORBIDDEN, "a reader's write is denied");
    // Tim administers realm 8 from a session bound to no graph.
    let mut tim = session(addr, "tim");
    ok(&mut tim, "CREATE ROLE auditors FOR REALM 8");
    // And Mia, bound to realm 7 from a second session, reads there.
    let mut mia7 = open_with(addr, &[("realm", Value::Int(7)), ("namespace", Value::Int(1))]);
    mia7.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s("mia")), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    let (tag, f) = read_one(&mut mia7);
    assert_eq!(tag, 0x70, "mia logs on to realm 7: {f:?}");
    ok(&mut mia7, "MATCH (n) RETURN count(n)");

    let of = |who: &str, event: &str, n: usize| {
        let (subject, event) = (format!("\"subject\":\"{who}\""), format!("\"event\":\"{event}\""));
        export_lines(&d, |l| l.contains(&subject) && l.contains(&event), n)
    };
    for (who, event) in [("mia", "denied"), ("tim", "ddl")] {
        let l = &of(who, event, 1)[0];
        assert_eq!(field(l, "realm"), "8", "{who}'s {event} is not filed under realm 8, where it acted: {l}");
    }
    // Each of Mia's logons is filed under the realm it bound, and each under
    // that realm's pseudonym: both resolve to her, and neither is the other's,
    // so erasing her from one realm leaves what she did in the other.
    let logons = of("mia", "auth_succeeded", 2);
    let in_realm = |r: &str| {
        logons
            .iter()
            .find(|l| field(l, "realm") == r)
            .unwrap_or_else(|| panic!("no auth_succeeded of mia's is filed under realm {r}: {logons:?}"))
    };
    let (in8, in7) = (in_realm("8"), in_realm("7"));
    assert_ne!(
        field(in8, "actor"),
        field(in7, "actor"),
        "mia's pseudonym is one realm's for what she did in both: it is not keyed on the realm she acted in"
    );
}

/// Every exported line `wanted` picks, once there are `n` of them. A line
/// the exporter is still writing is not one yet.
fn export_lines(d: &Dirs, wanted: impl Fn(&str) -> bool, n: usize) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = d.export();
        let found: Vec<String> = text
            .lines()
            .filter(|l| l.ends_with('}') && wanted(l))
            .map(str::to_string)
            .collect();
        if found.len() >= n {
            return found;
        }
        assert!(Instant::now() < deadline, "{} of {n} wanted lines in the audit export:\n{text}", found.len());
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The value of `name` in an exported line, as it is written there.
fn field<'a>(line: &'a str, name: &str) -> &'a str {
    field_of(line, name).unwrap_or_else(|| panic!("no {name} in {line}"))
}

/// The value of `name` in an exported line, if the line has one.
fn field_of<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let key = format!("\"{name}\":");
    let rest = &line[line.find(&key)? + key.len()..];
    let end = match rest.strip_prefix('"') {
        Some(quoted) => quoted.find('"').map_or(rest.len(), |i| i + 2),
        None => rest.find([',', '}']).unwrap_or(rest.len()),
    };
    Some(rest[..end].trim_matches('"'))
}

/// A principal refused on realm after realm it does not belong to is
/// pseudonymised under the system realm for every one of them, never once
/// per realm named. Each new realm a pseudonym is minted in is an entry the
/// trail keeps and rewrites for good, so a principal with no rights at all
/// could otherwise grow the table without bound by naming realms.
///
/// Each refusal of the first few realms an identity names in a minute is a
/// record of its own, filed under the realm it named. Past those, the first
/// still is, and the rest of its kind are counted together, into one record
/// filed under the system realm when the minute ends (remediation plan M28):
/// keyed on the realm named alone, every refusal naming a new one was a
/// record of its own, and naming realm after realm filled the identity's
/// share of the trail as fast as it could send.
#[test]
fn a_principal_refused_on_realm_after_realm_mints_no_pseudonym_for_each() {
    let d = Dirs::new("pseudonyms");
    let (server, _) = serve(config(&d, ""));
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    ok(&mut tad, "CREATE ROLE readers FOR REALM 7");
    ok(&mut tad, "GRANT READ ON REALM 7 TO readers");
    ok(&mut tad, "GRANT ROLE readers TO USER 'alice'");
    let mut alice = session(addr, "alice");
    let named = 100..116u32;
    // Four realms counted apart, and the first of the rest: each a record of
    // its own, filed under the realm it named.
    let apart = 100..105u32;
    let counted_before = engram_server::audit::counters::REPEATS_COUNTED.load(Ordering::Relaxed);
    for r in named.clone() {
        let (c, m) = refused(&mut alice, &format!("ROTATE KEYS FOR REALM {r}"));
        assert_eq!(c, FORBIDDEN, "{m}");
    }
    let wanted = |l: &str| l.contains("\"subject\":\"alice\"") && l.contains("\"event\":\"denied\"");
    export_lines(&d, wanted, apart.len());
    // What the exporter has yet to write of the batch it has taken.
    std::thread::sleep(Duration::from_millis(500));
    let denied = export_lines(&d, wanted, apart.len());
    let filed: Vec<u32> = denied.iter().map(|l| field(l, "realm").parse().expect("a realm")).collect();
    assert_eq!(
        filed,
        apart.clone().collect::<Vec<_>>(),
        "alice's refusals are not filed under the first realms they named, each a record of its own, and the rest \
         counted: {denied:?}"
    );
    // The rest reached the trail, as repetitions counted into one record.
    // The counter only rises, so another test of this file running beside
    // this one can add to it, never take from it.
    let counted = engram_server::audit::counters::REPEATS_COUNTED.load(Ordering::Relaxed) - counted_before;
    assert!(
        counted >= u64::from(named.end - apart.end),
        "only {counted} of alice's refusals on realms {}..{} reached the trail as repetitions",
        apart.end,
        named.end
    );
    let actors: std::collections::BTreeSet<&str> = denied.iter().map(|l| field(l, "actor")).collect();
    assert_eq!(
        actors.len(),
        1,
        "alice's refusals on {} realms she does not belong to minted {} pseudonyms: one more for every realm named",
        apart.len(),
        actors.len()
    );
}

/// An administrative statement the session refuses before its executor
/// sees it — here, one inside an explicit transaction — is filed under the
/// realm it names, as the executor's own refusals are: realm 8's retention
/// and holds keep the attempt on realm 8's keys, whatever session made it.
#[test]
fn an_administrative_statement_refused_before_its_executor_is_filed_under_the_realm_it_names() {
    let d = Dirs::new("pre-executor");
    let (server, _) = serve(config(&d, ""));
    let addr = server.addr;
    let mut tess = session(addr, "tess");
    tess.write_all(&msg(0x11, vec![map(&[])])).expect("begin");
    let (tag, f) = read_one(&mut tess);
    assert_eq!(tag, 0x70, "BEGIN: {f:?}");
    let (c, m) = refused(&mut tess, "ROTATE KEYS FOR REALM 8");
    assert_eq!(c, "Neo.ClientError.Transaction.ForbiddenDueToTransactionType", "{m}");
    let l = &export_lines(
        &d,
        |l| l.contains("\"subject\":\"tess\"") && l.contains("\"event\":\"denied\"") && l.contains("\"action\":\"ADMIN\""),
        1,
    )[0];
    assert_eq!(field(l, "realm"), "8", "a refusal before the executor is not filed under the realm it names: {l}");
}

/// A session's close is filed under the realm the session was bound to, as
/// everything it did there is — not the system realm's, where realm 8's
/// retention and holds never see it.
#[test]
fn a_sessions_close_is_filed_under_the_realm_it_was_bound_to() {
    let d = Dirs::new("closed");
    let (server, _) = serve(config(&d, ""));
    let addr = server.addr;
    let mut tess = session(addr, "tess");
    ok(&mut tess, "CREATE ROLE readers FOR REALM 8");
    ok(&mut tess, "GRANT READ ON REALM 8 TO readers");
    ok(&mut tess, "GRANT ROLE readers TO USER 'bob'");
    let mut bob = open_with(addr, &[("realm", Value::Int(8)), ("namespace", Value::Int(1))]);
    bob.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s("bob")), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    let (tag, f) = read_one(&mut bob);
    assert_eq!(tag, 0x70, "bob logs on to realm 8: {f:?}");
    ok(&mut bob, "MATCH (n) RETURN count(n)");
    let logon = export_lines(
        &d,
        |l| l.contains("\"subject\":\"bob\"") && l.contains("\"event\":\"auth_succeeded\""),
        1,
    )
    .remove(0);
    let connection = field(&logon, "connection").to_string();
    drop(bob);
    let closed = export_lines(
        &d,
        |l| l.contains("\"event\":\"session_closed\"") && field_of(l, "connection") == Some(connection.as_str()),
        1,
    )
    .remove(0);
    assert_eq!(field(&closed, "realm"), "8", "bob's session bound to realm 8 closed on another realm's record: {closed}");
}

/// Loopback confers nothing outside the development profile (decision D11):
/// a peer's address is all it is, and a proxy on the same host gives remote
/// traffic a loopback one. Over a real plaintext socket from 127.0.0.1, in
/// the default profile, the security administrator's statement is refused
/// by a refusal that names TLS and the profile, and the refusal is on the
/// record. The session is not: an administrator who also reads her realm
/// has her administrative statement refused and her data statement served,
/// on one plaintext session. A test of the plaintext policy itself, so its
/// server has no `[tls]` and its sessions are plaintext sockets of its own.
#[test]
fn an_administrative_statement_over_plaintext_loopback_is_refused_outside_development() {
    let d = Dirs::new("plaintext-loopback");
    // Rita administers realm 7 and reads it.
    let rita = format!(
        "[[auth.role]]\nname = \"readers\"\n\
         [[auth.grant]]\nrole = \"readers\"\naction = \"read\"\nresource = \"realm:7\"\n\
         [[auth.local]]\nsubject = \"rita\"\nverifier = {}\nrealms = [7]\nroles = [\"tenant_admin:7\", \"readers\"]\n",
        d.verifier("rita")
    );
    let (server, _) = serve(plaintext_config(&d, "default", &rita));
    let addr = server.addr;
    let plaintext = |who: &str| plaintext_session(TcpStream::connect(addr).expect("connect"), who);
    let mut rita = plaintext("rita");
    let (c, m) = refused(&mut rita, "CREATE ROLE auditors FOR REALM 7");
    assert_eq!(c, FORBIDDEN, "{m}");
    assert_eq!(
        ok(&mut rita, "MATCH (n) RETURN count(n)"),
        vec![vec![Value::Int(0)]],
        "a data statement over plaintext from loopback was not served"
    );
    let mut tad = plaintext("tad");
    let (c, m) = refused(&mut tad, "CREATE ROLE analysts FOR REALM 7");
    assert_eq!(c, FORBIDDEN, "{m}");
    assert!(m.contains("TLS") && m.contains("development"), "the refusal names neither TLS nor the profile: {m}");
    export_lines(
        &d,
        |l| l.contains("\"subject\":\"tad\"") && l.contains("\"event\":\"denied\"") && l.contains("\"action\":\"ADMIN\""),
        1,
    );
    let mut sec = plaintext("sec");
    let (c, _) = refused(&mut sec, "SHOW ROLES");
    assert_eq!(c, FORBIDDEN, "the security administrator administered over plaintext from loopback");
}

/// The positive control: the same statements from the same peer, in the
/// development profile, are served. Plaintext, as the test it controls is.
#[test]
fn an_administrative_statement_over_plaintext_loopback_works_in_development() {
    let d = Dirs::new("plaintext-development");
    let (server, _) = serve(plaintext_config(&d, "development", ""));
    let addr = server.addr;
    let plaintext = |who: &str| plaintext_session(TcpStream::connect(addr).expect("connect"), who);
    let mut tad = plaintext("tad");
    ok(&mut tad, "CREATE ROLE analysts FOR REALM 7");
    assert!(
        ok(&mut tad, "SHOW ROLES").iter().any(|r| r[0] == s("analysts") && r[1] == Value::Int(7)),
        "the role the development profile let realm 7's administrator create is not listed"
    );
    let mut sec = plaintext("sec");
    ok(&mut sec, "SHOW ROLES");
}

/// A DDL record named its command and its statement's digest and nothing it
/// acted on, so "who granted what to whom" could not be read back from the
/// trail (remediation plan L13). Each names its target now: the role, and
/// its realm for a tenant's; a grant's, a deny's or a revoke's effect,
/// action and resource, and a grant's or a deny's condition and expiry,
/// without which a conditioned or time-boxed grant would read as one for
/// everyone and for good; and a binding's grantee as a pseudonym — under the
/// realm the record is filed in, so the one the grantee's own records carry
/// there when it belongs to that realm — which the export resolves and the
/// trail's directory never holds in the clear.
#[test]
fn a_grant_record_names_its_role_resource_and_grantee() {
    let d = Dirs::new("targets");
    let (server, _) = serve(config(&d, ""));
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    ok(&mut tad, "CREATE ROLE analysts FOR REALM 7");
    ok(&mut tad, "GRANT READ ON GRAPH 7/1 TO analysts");
    ok(&mut tad, "DENY READ ON GRAPH 7/1 NODES Payroll TO analysts");
    ok(&mut tad, "GRANT ROLE analysts TO USER 'alice'");
    let mut alice = session(addr, "alice");
    ok(&mut alice, "MATCH (n) RETURN count(n)");
    // A local account carries no attributes, so a conditioned deny holds for
    // alice: made after her statement, which it would refuse.
    ok(
        &mut tad,
        "GRANT READ ON GRAPH 7/1 NODES Ledger TO analysts WHERE attr.team IN ['x', 'y'] \
         VALID UNTIL '2999-01-01T00:00:00Z'",
    );
    ok(&mut tad, "DENY READ ON GRAPH 7/1 NODES Ledger TO analysts WHERE attr.team = 'x'");
    ok(&mut tad, "REVOKE DENY READ ON GRAPH 7/1 NODES Payroll FROM analysts");
    ok(&mut tad, "REVOKE ROLE analysts FROM USER 'alice'");
    ok(&mut tad, "DROP ROLE analysts");

    let ddl = |command: &str| {
        let command = format!("\"command\":\"{command}\"");
        export_lines(&d, |l| l.contains("\"event\":\"ddl\"") && l.contains(&command), 1).remove(0)
    };
    for command in ["CREATE ROLE", "GRANT", "DENY", "GRANT ROLE", "REVOKE", "REVOKE ROLE", "DROP ROLE"] {
        let l = ddl(command);
        assert_eq!(field_of(&l, "role"), Some("analysts"), "{command}'s record names no role: {l}");
        assert_eq!(field_of(&l, "role_realm"), Some("7"), "{command}'s record does not say whose role it is: {l}");
    }
    for (command, effect, resource) in [
        ("GRANT", "GRANT", "graph 7/1"),
        ("DENY", "DENY", "graph 7/1 nodes Payroll"),
        ("REVOKE", "DENY", "graph 7/1 nodes Payroll"),
    ] {
        let l = ddl(command);
        assert_eq!(field_of(&l, "effect"), Some(effect), "{command}'s record does not say what it grants or takes: {l}");
        assert_eq!(field_of(&l, "action"), Some("READ"), "{command}'s record names no action: {l}");
        assert_eq!(field_of(&l, "resource"), Some(resource), "{command}'s record names no resource: {l}");
        assert_eq!(field_of(&l, "grantee"), None, "a grant to a role names a grantee: {l}");
        assert_eq!(field_of(&l, "condition"), None, "an unconditioned {command} names a condition: {l}");
        assert_eq!(field_of(&l, "valid_until_ms"), None, "a {command} without an expiry names one: {l}");
    }
    // The conditioned grant and deny, told apart from the unconditioned ones
    // by what their records say of them.
    for (command, condition, until) in [
        ("GRANT", "attr.team IN ['x', 'y']", Some("32472144000000")),
        ("DENY", "attr.team = 'x'", None),
    ] {
        let command = format!("\"command\":\"{command}\"");
        let l = export_lines(
            &d,
            |l| l.contains("\"event\":\"ddl\"") && l.contains(&command) && l.contains("\"resource\":\"graph 7/1 nodes Ledger\""),
            1,
        )
        .remove(0);
        assert_eq!(field_of(&l, "condition"), Some(condition), "a conditioned grant's record reads as unconditioned: {l}");
        assert_eq!(field_of(&l, "valid_until_ms"), until, "a grant's record does not say when it stops working: {l}");
    }
    // Alice's own logon, filed under realm 7, where she belongs: its actor
    // is the pseudonym her binding's records name her by.
    let logon = export_lines(&d, |l| l.contains("\"subject\":\"alice\"") && l.contains("\"event\":\"auth_succeeded\""), 1)
        .remove(0);
    assert_eq!(field(&logon, "realm"), "7", "alice's logon is not filed under her realm: {logon}");
    for command in ["GRANT ROLE", "REVOKE ROLE"] {
        let l = ddl(command);
        let grantee = field_of(&l, "grantee").unwrap_or_else(|| panic!("{command}'s record names no grantee: {l}"));
        assert!(
            grantee.len() == 32 && grantee.chars().all(|c| c.is_ascii_hexdigit()),
            "{command}'s grantee is not a pseudonym: {l}"
        );
        assert_eq!(grantee, field(&logon, "actor"), "{command}'s grantee is not the pseudonym alice's records carry: {l}");
        assert_eq!(field_of(&l, "grantee_issuer"), Some("local"), "the export does not resolve the grantee: {l}");
        assert_eq!(field_of(&l, "grantee_subject"), Some("alice"), "the export does not resolve the grantee: {l}");
        assert_eq!(field(&l, "subject"), "tad", "{command} is not tad's: {l}");
    }
    let held = files_holding(
        &d.p("audit"),
        &[b"alice".to_vec(), b"analysts".to_vec(), b"Payroll".to_vec(), b"attr.team".to_vec()],
    );
    assert!(held.is_empty(), "the trail's directory holds a target in the clear: {held:?}");
}

/// A grantee is kept whole — cut short, it would name another identity —
/// and its pseudonym is an entry the subject table keeps for good: a
/// `REVOKE ROLE` does not remove it, and the table is written whole on every
/// pass that changes it and read whole at boot. So `GRANT ROLE` refuses, by
/// name and before anything is recorded, a subject or an issuer longer than
/// any identity it could bind: a tenant's administrator granting and
/// revoking a role to names as long as a message holds would otherwise grow
/// the server's table, every tenant's trail behind it, for good.
#[test]
fn an_over_long_grantee_is_refused_before_anything_is_recorded() {
    let d = Dirs::new("long-grantee");
    let (server, _) = serve(config(&d, ""));
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    ok(&mut tad, "CREATE ROLE analysts FOR REALM 7");
    ok(&mut tad, "GRANT ROLE analysts TO USER 'alice'");
    let long = "m".repeat(32 * 1024);
    let as_subject = run(&mut tad, &format!("GRANT ROLE analysts TO USER '{long}'"));
    let as_issuer = run(&mut tad, &format!("GRANT ROLE analysts TO USER 'bob' ISSUER '{long}'"));
    // A statement recorded after both: once it is exported, the passes that
    // took anything before it have written the table, or are about to.
    ok(&mut tad, "CREATE ROLE auditors FOR REALM 7");
    export_lines(&d, |l| l.contains("\"command\":\"CREATE ROLE\"") && l.contains("\"role\":\"auditors\""), 1);
    let table = d.p("audit/subjects");
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        // Its segments together.
        let held: u64 = std::fs::read_dir(&table)
            .map(|dir| dir.flatten().filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum())
            .unwrap_or(0);
        assert!(
            held < long.len() as u64,
            "the subject table grew to {held} bytes: it holds a grantee {} bytes long",
            long.len()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let bindings = export_lines(&d, |l| l.contains("\"command\":\"GRANT ROLE\""), 1);
    assert_eq!(bindings.len(), 1, "an over-long grantee's binding is on the record: {bindings:?}");
    for (what, refused) in [("subject", as_subject), ("issuer", as_issuer)] {
        let (code, message) = refused.err().unwrap_or_else(|| panic!("a grantee's over-long {what} was bound"));
        assert_eq!(code, "Neo.ClientError.Statement.SemanticError", "{message}");
        assert!(
            message.contains(what) && message.contains(&engram_server::admin::MAX_GRANTEE_BYTES.to_string()),
            "the refusal does not name the bound on the {what}: {message}"
        );
    }
    // At the bound, a grantee is bound.
    ok(&mut tad, &format!("GRANT ROLE analysts TO USER '{}'", "m".repeat(engram_server::admin::MAX_GRANTEE_BYTES)));
}

// ─── Legal holds (remediation plan M35) ────────────────────────────────────

/// A server whose audit trail keeps records for no days and rotates every
/// second, so a test sees within seconds what a rotation drops and what a
/// legal hold keeps: two security administrators, the auditor, and the
/// administrators of realms 7 and 8. Served over TLS, as [`config`] is, and
/// administered over it with `admin_step_up` off.
fn holding_config(d: &Dirs) -> SecurityConfig {
    let mut text = format!(
        "[auth]\nadmin_step_up = false\n\n\
         {}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\nretention_days = 0\nrotation_interval_secs = 1\n\
         [[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [[namespace]]\nrealm = 8\nnamespace = 1\n",
        pki().tls_section(),
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        lit(&d.p("export/audit.jsonl")),
    );
    for (who, realms, roles) in [
        ("sec", "[]", "[\"security_admin\"]"),
        ("sue", "[]", "[\"security_admin\"]"),
        ("ann", "[]", "[\"auditor\"]"),
        ("tad", "[7]", "[\"tenant_admin:7\"]"),
        ("tess", "[8]", "[\"tenant_admin:8\"]"),
    ] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = {realms}\nroles = {roles}\n",
            d.verifier(who)
        ));
    }
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

/// Each record the audit chain holds now, oldest first: its sequence number
/// and the realm it is filed under, read from the file beside the running
/// server as a verifier reads it. A read that meets the file being replaced
/// by a rotation is tried again.
fn chain(d: &Dirs) -> Vec<(u64, u32)> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match engram_log::Wal::scan_file(&d.p("audit/audit.wal")) {
            Ok(scan) => return scan.entries.iter().map(|e| (e.seq, e.header.realm.0)).collect(),
            Err(e) => {
                assert!(Instant::now() < deadline, "the audit chain cannot be read: {e}");
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// The sequence numbers of the records of `realm` the chain holds.
fn of_realm(held: &[(u64, u32)], realm: u32) -> Vec<u64> {
    held.iter().filter(|(_, r)| *r == realm).map(|(seq, _)| *seq).collect()
}

/// Wait until rotation has dropped everything before realm `realm`'s first
/// record — the chain starts there, which only a hold in force stops it at —
/// and then for three seconds more, a rotation or more at one a second, and
/// return the realm's records, which every rotation in that time kept. A
/// rotation that a hold stops leaves no record, so how many ran is not seen.
fn kept_by_a_hold(d: &Dirs, realm: u32) -> Vec<u64> {
    wait_until(&format!("rotation reaches realm {realm}'s first record"), Duration::from_secs(30), || {
        chain(d).first().is_some_and(|(_, r)| *r == realm)
    });
    let held = of_realm(&chain(d), realm);
    std::thread::sleep(Duration::from_secs(3));
    let after = chain(d);
    let first = after.first().map(|(seq, _)| *seq);
    assert_eq!(first, held.first().copied(), "a rotation went past a held realm's first record: {after:?}");
    for seq in &held {
        assert!(after.iter().any(|(s, _)| s == seq), "a rotation dropped record {seq} of held realm {realm}: {after:?}");
    }
    held
}

/// The pending request a statement under dual control answered with.
fn request_id(rows: &[Vec<Value>]) -> String {
    assert_eq!(rows[0][1], s("pending"), "{rows:?}");
    match &rows[0][0] {
        Value::Str(id) => id.clone(),
        other => panic!("a request id: {other:?}"),
    }
}

/// `SET LEGAL HOLD ON REALM r` (remediation plan M35): the trail's rotation,
/// which drops a realm's records past their retention as it drops any, stops
/// at the held realm's first record and keeps it and every record after it,
/// rotation after rotation. A security administrator places it, and nobody
/// else; the statement and the hold are on the record.
#[test]
fn a_legal_hold_set_by_statement_stops_rotation_for_its_realm() {
    let d = Dirs::new("hold");
    let (server, _) = serve(holding_config(&d));
    let addr = server.addr;
    let mut sec = session(addr, "sec");
    let mut tess = session(addr, "tess");
    let mut tad = session(addr, "tad");

    // Without a hold, realm 8's records go at the next rotation.
    ok(&mut tess, "CREATE ROLE before FOR REALM 8");
    wait_until("rotation drops realm 8's records", Duration::from_secs(30), || of_realm(&chain(&d), 8).is_empty());

    for who in [&mut tess, &mut tad] {
        let (c, m) = refused(who, "SET LEGAL HOLD ON REALM 8");
        assert_eq!(c, FORBIDDEN, "a legal hold is a security administrator's: {m}");
    }
    ok(&mut sec, "SET LEGAL HOLD ON REALM 8");
    ok(&mut tess, "CREATE ROLE held FOR REALM 8");
    ok(&mut tad, "CREATE ROLE beside FOR REALM 7");
    let held = kept_by_a_hold(&d, 8);
    assert!(!held.is_empty());

    let text = wait_for_export(&d, "\"event\":\"legal_hold\"");
    let hold = text
        .lines()
        .find(|l| l.contains("\"event\":\"legal_hold\""))
        .expect("the hold's record");
    assert_eq!(field(hold, "held_realm"), "8", "{hold}");
    assert_eq!(field(hold, "on"), "true", "{hold}");
    let statement = export_lines(&d, |l| l.contains("\"command\":\"SET LEGAL HOLD\""), 1);
    assert_eq!(field(&statement[0], "realm"), "8", "the statement is filed under the realm it holds: {statement:?}");
    assert_eq!(field(&statement[0], "subject"), "sec", "{statement:?}");
}

/// `RELEASE LEGAL HOLD ON REALM r` runs under dual control (remediation plan
/// M35): one security administrator's release is a request and leaves the
/// hold standing, the requester cannot approve it, nor can anyone without
/// the right, and a second security administrator's approval lifts it.
#[test]
fn releasing_a_legal_hold_needs_a_second_approver() {
    let d = Dirs::new("release");
    let (server, _) = serve(holding_config(&d));
    let addr = server.addr;
    let mut sec = session(addr, "sec");
    let mut sue = session(addr, "sue");
    let mut tess = session(addr, "tess");
    let (c, _) = refused(&mut sec, "RELEASE LEGAL HOLD ON REALM 8");
    assert_eq!(c, "Neo.ClientError.Statement.SemanticError", "a realm under no hold has none to release");
    ok(&mut sec, "SET LEGAL HOLD ON REALM 8");
    ok(&mut tess, "CREATE ROLE held FOR REALM 8");

    let (c, _) = refused(&mut tess, "RELEASE LEGAL HOLD ON REALM 8");
    assert_eq!(c, FORBIDDEN, "releasing a hold is a security administrator's");
    let id = request_id(&ok(&mut sec, "RELEASE LEGAL HOLD ON REALM 8"));
    let listed = ok(&mut sue, "SHOW REQUESTS");
    assert!(
        listed.iter().any(|r| r[0] == s(&id) && r[1] == s("RELEASE LEGAL HOLD ON REALM 8") && r[2] == s("local/sec")),
        "{listed:?}"
    );
    // Requested, and not approved: the hold stands.
    kept_by_a_hold(&d, 8);
    let (c, m) = refused(&mut sec, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(c, FORBIDDEN, "the requester cannot approve: {m}");
    let (c, _) = refused(&mut tess, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(c, FORBIDDEN, "nor can someone without the right");
    kept_by_a_hold(&d, 8);

    let done = ok(&mut sue, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(done[0][1], s("executed"));
    let text = wait_for_export(&d, "\"on\":false");
    assert!(text.contains("\"op\":\"request RELEASE LEGAL HOLD\""), "the request is on the record");
    assert!(text.contains("\"op\":\"approve RELEASE LEGAL HOLD\""), "and so is its approval");
    let lifted = export_lines(&d, |l| l.contains("\"event\":\"legal_hold\"") && l.contains("\"on\":false"), 1);
    assert_eq!(field(&lifted[0], "held_realm"), "8", "{lifted:?}");
    let (c, _) = refused(&mut sue, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(c, "Neo.ClientError.Statement.SemanticError", "a request runs once");
}

/// `SHOW LEGAL HOLDS` lists the legal holds in force, over the wire, to a
/// security administrator and to the auditor: each held realm, when its hold
/// was placed, and the release that waits for approval. A tenant's
/// administrator is refused, and a released hold is listed no more.
#[test]
fn the_legal_holds_in_force_are_listed_to_a_security_administrator_and_the_auditor() {
    let d = Dirs::new("listed");
    let (server, _) = serve(holding_config(&d));
    let addr = server.addr;
    let mut sec = session(addr, "sec");
    let mut sue = session(addr, "sue");
    let mut ann = session(addr, "ann");
    let mut tess = session(addr, "tess");
    assert!(ok(&mut sec, "SHOW LEGAL HOLDS").is_empty(), "no hold is placed yet");
    ok(&mut sec, "SET LEGAL HOLD ON REALM 8");
    let id = request_id(&ok(&mut sec, "RELEASE LEGAL HOLD ON REALM 8"));
    for (who, sock) in [("sec", &mut sec), ("ann", &mut ann)] {
        let listed = ok(sock, "SHOW LEGAL HOLDS");
        assert_eq!(listed.len(), 1, "{who}: {listed:?}");
        assert_eq!(listed[0][0], Value::Int(8), "{who}: {listed:?}");
        let Value::Str(since) = &listed[0][1] else {
            panic!("{who}: when the hold was placed: {listed:?}");
        };
        assert!(epoch_secs(since) > 1_700_000_000, "{who}: placed at {since}");
        assert_eq!(listed[0][2], s(&id), "{who}: the release waiting: {listed:?}");
    }
    let (c, m) = refused(&mut tess, "SHOW LEGAL HOLDS");
    assert_eq!(c, FORBIDDEN, "a tenant's administrator listed the holds: {m}");
    ok(&mut sue, &format!("APPROVE REQUEST '{id}'"));
    assert!(ok(&mut ann, "SHOW LEGAL HOLDS").is_empty(), "a released hold is still listed");
}

/// The positive control of a hold (remediation plan M35): while it stands,
/// rotation keeps the held realm's records; once its release is approved,
/// the next rotation drops them, as it drops every record past retention.
#[test]
fn rotation_resumes_after_a_legal_hold_is_released() {
    let d = Dirs::new("resume");
    let (server, _) = serve(holding_config(&d));
    let addr = server.addr;
    let mut sec = session(addr, "sec");
    let mut sue = session(addr, "sue");
    let mut tess = session(addr, "tess");
    ok(&mut sec, "SET LEGAL HOLD ON REALM 8");
    ok(&mut tess, "CREATE ROLE held FOR REALM 8");
    let held = kept_by_a_hold(&d, 8);

    let id = request_id(&ok(&mut sec, "RELEASE LEGAL HOLD ON REALM 8"));
    ok(&mut sue, &format!("APPROVE REQUEST '{id}'"));
    wait_until("rotation drops the released realm's records", Duration::from_secs(30), || {
        let now = chain(&d);
        !now.iter().any(|(seq, _)| held.contains(seq)) && of_realm(&now, 8).is_empty()
    });
}

/// `BIND ORG` names the issuer whose tokens carry the organisation
/// (remediation plan L2). One without it held for that organisation id from
/// every issuer the server trusts, so any of them could put members of its
/// own in the realm. It is refused by name, before any request is made; one
/// naming its issuer waits for a second security administrator as before,
/// and `UNBIND ORG` without an issuer is still a statement, which takes away
/// a binding for every issuer an earlier release made.
#[test]
fn bind_org_without_an_issuer_is_refused() {
    let d = Dirs::new("bind-org");
    let (server, _) = serve(config(&d, ""));
    let addr = server.addr;
    let mut sec = session(addr, "sec");
    for q in ["BIND ORG 'acme' TO REALM 7", "BIND ORG 'acme' ISSUER '' TO REALM 7"] {
        let (c, m) = refused(&mut sec, q);
        assert_eq!(c, "Neo.ClientError.Statement.SemanticError", "{q}: {m}");
        assert!(m.contains("ISSUER"), "{q} is refused by name: {m}");
    }
    assert!(ok(&mut sec, "SHOW REQUESTS").is_empty(), "a refused binding asked for an approval");
    let asked = ok(&mut sec, "BIND ORG 'acme' ISSUER 'https://idp.example' TO REALM 7");
    assert_eq!(asked[0][1], s("pending"), "a binding naming its issuer is a request: {asked:?}");
    let (_, m) = refused(&mut sec, "UNBIND ORG 'acme'");
    assert!(m.contains("is not bound"), "UNBIND ORG without an issuer was refused for another reason: {m}");
}

/// Seconds since the epoch of `t`, as `SHOW REQUESTS` writes a time:
/// `YYYY-MM-DDTHH:MM:SSZ`.
fn epoch_secs(t: &str) -> i64 {
    let num = |a: usize, b: usize| t[a..b].parse::<i64>().unwrap_or_else(|_| panic!("not a time: {t}"));
    let (y, m, d) = (num(0, 4), num(5, 7), num(8, 10));
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + num(11, 13) * 3600 + num(14, 16) * 60 + num(17, 19)
}

/// `[auth] request_window_hours` is how long a request waits for its
/// approval: at two hours, a `BIND ORG` request expires two hours after it
/// was made, as its answer and `SHOW REQUESTS` say, where at the default it
/// expires a day after.
#[test]
fn a_request_waits_for_its_approval_as_long_as_the_file_says() {
    assert_eq!(epoch_secs("1970-01-02T00:00:01Z"), 86_401, "the test's own reading of a time");
    for (extra, hours) in [("request_window_hours = 2", 2), ("", 24)] {
        let d = Dirs::new("window");
        let (server, _) = serve(config(&d, extra));
        let addr = server.addr;
        let mut sec = session(addr, "sec");
        let asked = ok(&mut sec, "BIND ORG 'acme' ISSUER 'https://idp.example' TO REALM 7");
        assert_eq!(asked[0][1], s("pending"), "{extra:?}: {asked:?}");
        let listed = ok(&mut sec, "SHOW REQUESTS");
        let row = listed
            .iter()
            .find(|r| r[0] == asked[0][0])
            .unwrap_or_else(|| panic!("the request is not listed: {listed:?}"));
        let (Value::Str(at), Value::Str(expires)) = (&row[3], &row[4]) else {
            panic!("a request's times: {row:?}");
        };
        assert_eq!(
            epoch_secs(expires) - epoch_secs(at),
            hours * 3600,
            "{extra:?}: requested at {at}, expiring at {expires}"
        );
        assert_eq!(asked[0][2], row[4], "the request's answer and its listing name one expiry");
    }
}
