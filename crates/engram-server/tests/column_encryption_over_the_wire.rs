#![allow(clippy::disallowed_methods)]
//! Column encryption end to end (security milestone §6.5): a tenant's
//! administrator encrypts columns of a populated graph over a real socket,
//! grants `DECRYPT` and `SEARCH` on them, and each session reads exactly
//! what its grants allow — with the refusals, the reads of an audited column,
//! the rotation, the forced decrypt and the column shred all on the record.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::ServerConfig;
use engram_store::{AtRest, Store};
use engram_test_tls::{Stream, pki};

/// Each test's server, stopped as its test ends: a test here reads the
/// process's count of the repetitions its trail counted, which a server an
/// earlier test left running counted into too (ledger L-1730).
#[path = "support/served.rs"]
mod served;

use served::{Served, serve_until_dropped};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dirs(PathBuf);

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-col-{tag}-{}-{}",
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

/// The cast: two security administrators, two key administrators, an
/// auditor, realm 7's administrator, and a user in each of realms 7 and 8
/// who can do nothing until someone grants it. The server serves TLS, as a
/// deployment does, and the administrators administer over it with
/// `admin_step_up` off.
fn config(d: &Dirs, extra: &str) -> SecurityConfig {
    let mut text = format!(
        "[auth]\nadmin_step_up = false\n{extra}\n\
         {}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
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
        ("aud", "[]", "[\"auditor\"]"),
        ("kate", "[]", "[\"key_admin\"]"),
        ("omar", "[]", "[\"key_admin\"]"),
        ("tad", "[7]", "[\"tenant_admin:7\"]"),
        ("tess", "[8]", "[\"tenant_admin:8\"]"),
        ("alice", "[7]", "[]"),
        ("carl", "[7]", "[]"),
        ("dan", "[7]", "[]"),
        ("bob", "[8]", "[]"),
    ] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = {realms}\nroles = {roles}\n",
            d.verifier(who)
        ));
    }
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

fn serve(sec: SecurityConfig) -> (Served, Arc<AtRest>) {
    let (server, store) = serve_store(sec);
    (server, Arc::clone(store.at_rest().expect("at rest")))
}

/// [`serve`], keeping a handle on the store, for what is on disk.
fn serve_store(sec: SecurityConfig) -> (Served, Store) {
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let at_rest = AtRest::new(ring, Arc::new(engram_server::unix_ms));
    let store = Store::with_at_rest(Arc::clone(&at_rest));
    let kept = store.clone();
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    (serve_until_dropped(move || (store, Realm(7), Namespace(1)), cfg), kept)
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
    assert_eq!(read_one(&mut sock).0, 0x70, "HELLO");
    sock
}

/// LOGON as `who`: the reply's tag, and the connection.
fn try_logon(addr: SocketAddr, who: &str) -> (u8, Vec<Value>, Stream) {
    let mut sock = open(addr);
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

/// RUN + PULL: `Ok(records)` or `Err((code, message))`, the session reset
/// after a failure.
fn run(sock: &mut Stream, q: &str) -> Result<Vec<Vec<Value>>, (String, String)> {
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

fn ok(sock: &mut Stream, q: &str) -> Vec<Vec<Value>> {
    run(sock, q).unwrap_or_else(|(c, m)| panic!("{q}: {c}: {m}"))
}

fn refused(sock: &mut Stream, q: &str) -> (String, String) {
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

/// The tenant's administrator gives realm 7 three roles and binds them.
fn staff(tad: &mut Stream) {
    for q in [
        "CREATE ROLE staff FOR REALM 7",
        "GRANT READ ON REALM 7 TO staff",
        "GRANT WRITE ON REALM 7 TO staff",
        "GRANT SCHEMA ON REALM 7 TO staff",
        "CREATE ROLE payroll FOR REALM 7",
        "CREATE ROLE support FOR REALM 7",
        "GRANT ROLE staff TO USER 'alice'",
        "GRANT ROLE staff TO USER 'carl'",
        "GRANT ROLE staff TO USER 'dan'",
        "GRANT ROLE payroll TO USER 'alice'",
        "GRANT ROLE support TO USER 'carl'",
    ] {
        ok(tad, q);
    }
}

fn props_of(v: &Value) -> Vec<String> {
    match v {
        Value::Node { props, .. } => props.keys().cloned().collect(),
        other => panic!("not a node: {other:?}"),
    }
}

#[test]
fn a_column_is_encrypted_granted_searched_and_audited_over_the_wire() {
    let d = Dirs::new("columns");
    let (server, _) = serve(config(&d, ""));
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    staff(&mut tad);
    let mut dan = session(addr, "dan");
    for i in 0..120 {
        ok(
            &mut dan,
            &format!(
                "CREATE (:P {{name: 'p{i}', salary: {}, email: 'p{i}@example.com', plan: '{}'}})",
                1000 + i,
                if i % 2 == 0 { "gold" } else { "free" }
            ),
        );
    }

    // A column key, and three columns encrypted over data already there.
    let rows = ok(&mut tad, "CREATE COLUMN KEY hr_pii ON GRAPH 7/1");
    assert_eq!(rows[0][0], s("hr_pii"));
    let rows = ok(&mut tad, "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr_pii");
    assert_eq!((rows[0][1].clone(), rows[0][3].clone()), (s("RANDOMIZED"), Value::Int(120)), "{rows:?}");
    let rows = ok(&mut tad, "ALTER PROPERTY email ON GRAPH 7/1 ENCRYPT WITH KEY hr_pii MODE SEARCHABLE");
    assert_eq!(rows[0][5], s(""), "120 distinct emails: no warning");
    let rows = ok(&mut tad, "ALTER PROPERTY plan ON GRAPH 7/1 ENCRYPT WITH KEY hr_pii MODE SEARCHABLE");
    match &rows[0][5] {
        Value::Str(w) => assert!(w.contains("2 distinct values among 120 rows") && w.contains("RANDOMIZED"), "{w}"),
        other => panic!("{other:?}"),
    }
    ok(&mut tad, "GRANT DECRYPT ON GRAPH 7/1 PROPERTIES salary TO payroll");
    ok(&mut tad, "GRANT SEARCH ON GRAPH 7/1 PROPERTIES email TO support");

    // Payroll reads salaries and nothing else encrypted.
    let mut alice = session(addr, "alice");
    assert_eq!(ok(&mut alice, "MATCH (n:P {name: 'p3'}) RETURN n.salary"), vec![vec![Value::Int(1003)]]);
    let (c, m) = refused(&mut alice, "MATCH (n:P) RETURN n.email");
    assert_eq!(c, FORBIDDEN, "{m}");
    assert!(m.contains("`email`") && m.contains("DECRYPT"), "{m}");
    // Support finds by email, and never sees one.
    let mut carl = session(addr, "carl");
    assert_eq!(ok(&mut carl, "MATCH (n:P {email: 'p7@example.com'}) RETURN n.name"), vec![vec![s("p7")]]);
    for prop in ["email", "salary"] {
        let (c, m) = refused(&mut carl, &format!("MATCH (n:P) RETURN n.{prop} LIMIT 1"));
        assert_eq!(c, FORBIDDEN, "{m}");
        assert!(m.contains(&format!("`{prop}`")) && m.contains("DECRYPT"), "{m}");
    }
    // Everyone else sees the rows without the columns.
    let rows = ok(&mut dan, "MATCH (n:P {name: 'p1'}) RETURN n");
    assert_eq!(props_of(&rows[0][0]), vec!["name".to_string()], "only the unencrypted property");
    let (c, m) = refused(&mut dan, "MATCH (n:P) WHERE n.salary > 1050 RETURN n.name");
    assert_eq!(c, "Neo.ClientError.Statement.SemanticError", "an order is refused by the mode, whoever asks: {m}");
    assert!(m.contains("order-revealing"), "{m}");
    wait_for_export(&d, "\"action\":\"DECRYPT\"");

    // Nothing indexes an encrypted property, and nothing indexed is encrypted.
    let (_, m) = refused(&mut dan, "CREATE INDEX FOR (n:P) ON (n.email)");
    assert!(m.contains("`email` is encrypted"), "{m}");
    ok(&mut dan, "CREATE INDEX name_idx FOR (n:P) ON (n.name)");
    let (_, m) = refused(&mut tad, "ALTER PROPERTY name ON GRAPH 7/1 ENCRYPT WITH KEY hr_pii");
    assert!(m.contains("name_idx"), "{m}");

    // What is encrypted, and how, for the tenant to review.
    let listed = ok(&mut tad, "SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1");
    assert_eq!(listed.len(), 3, "{listed:?}");
    assert!(listed.iter().all(|r| r[6] == Value::Int(0) && r[7] == s("ACTIVE")), "nothing awaits backfill, and every column is active: {listed:?}");

    // Reads of an audited column are on the record.
    ok(&mut tad, "ALTER PROPERTY salary ON GRAPH 7/1 AUDIT READS");
    ok(&mut alice, "MATCH (n:P) WHERE n.name IN ['p1', 'p2'] RETURN n.salary");
    let text = wait_for_export(&d, "\"event\":\"data_access\"");
    assert!(text.contains("7/1/salary"), "{text}");

    // A rotation: new values under the new generation, old ones still open.
    let rows = ok(&mut tad, "ROTATE COLUMN KEY hr_pii ON GRAPH 7/1");
    assert_ne!(rows[0][1], Value::Int(0));
    ok(&mut dan, "CREATE (:P {name: 'new', salary: 5})");
    assert_eq!(
        ok(&mut alice, "MATCH (n:P) WHERE n.name IN ['p0', 'new'] RETURN n.salary ORDER BY n.name"),
        vec![vec![Value::Int(5)], vec![Value::Int(1000)]]
    );

    // Back to plaintext only with FORCE, and only on two people's word.
    let (_, m) = refused(&mut tad, "ALTER PROPERTY plan ON GRAPH 7/1 DECRYPT");
    assert!(m.contains("FORCE"), "{m}");
    let rows = ok(&mut tad, "ALTER PROPERTY plan ON GRAPH 7/1 DECRYPT FORCE");
    assert_eq!(rows[0][1], s("pending"));
    let Value::Str(id) = rows[0][0].clone() else { panic!("{rows:?}") };
    assert_eq!(refused(&mut tad, &format!("APPROVE REQUEST '{id}'")).0, FORBIDDEN, "not by the one who asked");
    let mut kate = session(addr, "kate");
    ok(&mut kate, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(ok(&mut dan, "MATCH (n:P) WHERE n.plan = 'gold' RETURN count(n)"), vec![vec![Value::Int(60)]]);

    // The column shred: the key's columns open for no one; the rows remain.
    let rows = ok(&mut kate, "DROP COLUMN KEY hr_pii ON GRAPH 7/1 CASCADE");
    let Value::Str(id) = rows[0][0].clone() else { panic!("{rows:?}") };
    assert_eq!(refused(&mut kate, &format!("APPROVE REQUEST '{id}'")).0, FORBIDDEN);
    let mut omar = session(addr, "omar");
    ok(&mut omar, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(
        ok(&mut alice, "MATCH (n:P {name: 'p3'}) RETURN n.name, n.salary, n.email"),
        vec![vec![s("p3"), Value::Null, Value::Null]],
        "salary and email are gone everywhere; the row is not"
    );
    // Still listed — shredded, so a write to either is refused, not stored
    // in the clear — with nothing awaiting a backfill.
    let listed = ok(&mut tad, "SHOW ENCRYPTED PROPERTIES");
    assert_eq!(
        listed.iter().map(|r| (r[1].clone(), r[6].clone(), r[7].clone())).collect::<Vec<_>>(),
        vec![(s("email"), Value::Int(0), s("SHREDDED")), (s("salary"), Value::Int(0), s("SHREDDED"))],
        "{listed:?}"
    );
    let text = wait_for_export(&d, "\"op\":\"destroy column key\"");
    assert!(text.contains("approve DROP COLUMN KEY"), "{text}");

    // A column per label is refused by name.
    ok(&mut tad, "CREATE COLUMN KEY k2 ON GRAPH 7/1");
    let (_, m) = refused(&mut tad, "ALTER LABEL P ON GRAPH 7/1 ENCRYPT phone WITH KEY k2");
    assert!(m.contains("label"), "{m}");
}

#[test]
fn column_statements_are_the_tenants_and_the_key_administrators_and_nobody_elses() {
    let d = Dirs::new("colrights");
    let (server, _) = serve(config(&d, ""));
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    staff(&mut tad);
    let mut sec = session(addr, "sec");
    let mut tess = session(addr, "tess");
    let mut dan = session(addr, "dan");
    for (who, sock) in [("the security administrator", &mut sec), ("another tenant's administrator", &mut tess), ("a member", &mut dan)] {
        let (c, _) = refused(sock, "CREATE COLUMN KEY k ON GRAPH 7/1");
        assert_eq!(c, FORBIDDEN, "{who}");
    }
    let mut kate = session(addr, "kate");
    ok(&mut kate, "CREATE COLUMN KEY k ON GRAPH 7/1");
    ok(&mut tad, "ALTER PROPERTY ssn ON GRAPH 7/1 ENCRYPT WITH KEY k");
    let (c, _) = refused(&mut tess, "SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1");
    assert_eq!(c, FORBIDDEN, "realm 8's administrator sees none of realm 7's columns");
    assert!(ok(&mut tess, "SHOW ENCRYPTED PROPERTIES").is_empty());
    assert_eq!(ok(&mut sec, "SHOW ENCRYPTED PROPERTIES").len(), 1, "a security administrator reviews every graph's");
    // The tenant's own administrator cannot read the column it encrypted:
    // administering a realm is not reading it.
    let (c, _) = refused(&mut tad, "MATCH (n) RETURN n.ssn");
    assert_eq!(c, FORBIDDEN);
    // Nor does who reads the realm, by name; who is given DECRYPT on it does.
    let (c, m) = refused(&mut dan, "MATCH (n) RETURN n.ssn");
    assert_eq!(c, FORBIDDEN, "{m}");
    assert!(m.contains("`ssn`") && m.contains("DECRYPT"), "{m}");
    ok(&mut tad, "GRANT DECRYPT ON GRAPH 7/1 PROPERTIES ssn TO payroll");
    ok(&mut session(addr, "alice"), "MATCH (n) RETURN n.ssn");
}

/// The auditor reads and reviews, and changes nothing (security milestone
/// §4.4, remediation plan M12): not what a column's reads put on the record
/// — switching that off hides what the auditor exists to see — nor anything
/// else an administrative statement changes. Switching it off is a security
/// administrator's, on a second one's word; a tenant's administrator may
/// switch it on.
#[test]
fn an_auditor_changes_nothing() {
    let d = Dirs::new("auditor");
    let (server, _) = serve(config(&d, ""));
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    staff(&mut tad);
    ok(&mut tad, "CREATE COLUMN KEY hr ON GRAPH 7/1");
    ok(&mut tad, "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr");
    ok(&mut tad, "ALTER PROPERTY salary ON GRAPH 7/1 AUDIT READS");
    let audited = |sock: &mut Stream| ok(sock, "SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1")[0][5].clone();

    let mut aud = session(addr, "aud");
    let mut sec = session(addr, "sec");
    let mut kate = session(addr, "kate");
    let rows = ok(&mut kate, "DESTROY KEYS FOR REALM 7");
    let Value::Str(pending) = rows[0][0].clone() else { panic!("{rows:?}") };
    for q in [
        "ALTER PROPERTY salary ON GRAPH 7/1 NO AUDIT READS".to_string(),
        "ALTER PROPERTY salary ON GRAPH 7/1 AUDIT READS".into(),
        "CREATE ROLE spies FOR REALM 7".into(),
        "CREATE ROLE spies".into(),
        "DROP ROLE staff".into(),
        "GRANT READ ON REALM 7 TO staff".into(),
        "DENY READ ON GRAPH 7/1 PROPERTIES salary TO staff".into(),
        "REVOKE READ ON REALM 7 FROM staff".into(),
        "GRANT ROLE staff TO USER 'bob'".into(),
        "REVOKE ROLE staff FROM USER 'alice'".into(),
        "REVOKE SESSIONS FOR USER 'alice'".into(),
        "BIND ORG 'o' TO REALM 7".into(),
        "UNBIND ORG 'o'".into(),
        "CREATE NAMESPACE 9 AS SYSTEM".into(),
        "ROTATE KEYS FOR REALM 7".into(),
        "DESTROY KEYS FOR REALM 8".into(),
        "UNBIND REALM 7 KEYS".into(),
        format!("APPROVE REQUEST '{pending}'"),
        "CREATE COLUMN KEY k ON GRAPH 7/1".into(),
        "ROTATE COLUMN KEY hr ON GRAPH 7/1".into(),
        "DROP COLUMN KEY hr ON GRAPH 7/1 CASCADE".into(),
        "ALTER PROPERTY email ON GRAPH 7/1 ENCRYPT WITH KEY hr".into(),
        "ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE".into(),
    ] {
        let (c, m) = refused(&mut aud, &q);
        assert_eq!(c, FORBIDDEN, "the auditor ran {q}: {m}");
    }
    // It still reviews.
    assert!(!ok(&mut aud, "SHOW PRIVILEGES").is_empty());
    assert_eq!(audited(&mut aud), Value::Bool(true), "the column's reads are still on the record");
    assert!(ok(&mut aud, "SHOW REQUESTS").iter().any(|r| r[0] == s(&pending)));

    // Switching the record off is not the tenant's either, and one security
    // administrator's word is a request.
    let (c, _) = refused(&mut tad, "ALTER PROPERTY salary ON GRAPH 7/1 NO AUDIT READS");
    assert_eq!(c, FORBIDDEN, "a tenant's administrator does not switch its own record off");
    let rows = ok(&mut sec, "ALTER PROPERTY salary ON GRAPH 7/1 NO AUDIT READS");
    assert_eq!(rows[0][1], s("pending"), "{rows:?}");
    let Value::Str(id) = rows[0][0].clone() else { panic!("{rows:?}") };
    assert_eq!(audited(&mut aud), Value::Bool(true), "nothing changes until a second principal approves");
    for who in [&mut sec, &mut aud, &mut tad] {
        assert_eq!(refused(who, &format!("APPROVE REQUEST '{id}'")).0, FORBIDDEN);
    }
    let mut sue = session(addr, "sue");
    assert_eq!(ok(&mut sue, &format!("APPROVE REQUEST '{id}'"))[0][1], s("executed"));
    assert_eq!(audited(&mut aud), Value::Bool(false));
    let text = wait_for_export(&d, "approve NO AUDIT READS");
    assert!(text.contains("request NO AUDIT READS"), "the request is on the record: {text}");
    // And a tenant's administrator switches it on again, alone.
    ok(&mut tad, "ALTER PROPERTY salary ON GRAPH 7/1 AUDIT READS");
    assert_eq!(audited(&mut aud), Value::Bool(true));
}

/// Graph 7/1's rows of `kind`, as the store holds them.
///
/// Read under graph 7/1's own key view: once the server's boot completes its store refuses a read with no
/// key view, a test's as much as a forgotten thread's.
fn rows_of(store: &Store, kind: engram_key::Kind) -> Vec<(Vec<u8>, Vec<u8>)> {
    engram_store::with_key_view(engram_store::MaintenanceView::graph(Realm(7), Namespace(1)), || {
        store.scan(&engram_key::KeyPrefix {
            realm: Realm(7),
            namespace: Namespace(1),
            kind,
            partition: engram_key::Partition(0),
        })
    })
}

/// `DROP COLUMN KEY … CASCADE` on graph 7/1, requested by one key
/// administrator and approved by the other.
fn shred(addr: SocketAddr, key: &str) {
    let mut kate = session(addr, "kate");
    let rows = ok(&mut kate, &format!("DROP COLUMN KEY {key} ON GRAPH 7/1 CASCADE"));
    let Value::Str(id) = rows[0][0].clone() else { panic!("{rows:?}") };
    let mut omar = session(addr, "omar");
    ok(&mut omar, &format!("APPROVE REQUEST '{id}'"));
}

#[test]
fn a_dropped_column_key_refuses_plaintext_writes_to_its_property() {
    let d = Dirs::new("shredwrite");
    let (server, store) = serve_store(config(&d, ""));
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    staff(&mut tad);
    let mut dan = session(addr, "dan");
    for i in 0..10 {
        ok(&mut dan, &format!("CREATE (:P {{name: 'p{i}', salary: {}}})", 1000 + i));
    }
    ok(&mut tad, "CREATE COLUMN KEY hr ON GRAPH 7/1");
    ok(&mut tad, "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr");
    shred(addr, "hr");

    // The catalogue still says the property is encrypted — shredded — so a
    // write to it is refused by name rather than stored in the clear.
    let counted_before = engram_server::audit::counters::REPEATS_COUNTED.load(Ordering::Relaxed);
    for q in [
        "CREATE (:P {name: 'after', salary: 'salarymarker-after'})",
        "MATCH (n:P {name: 'p1'}) SET n.salary = 'salarymarker-after'",
        "MATCH (n:P {name: 'p2'}) SET n += {salary: 'salarymarker-after'}",
    ] {
        let (c, m) = refused(&mut dan, q);
        assert_eq!(c, FORBIDDEN, "{q}: {m}");
        assert!(m.contains("`salary`") && m.contains("destroyed"), "{q}: {m}");
    }
    // Each is on the record as the refused write it was, not as a read. The
    // first is a record of its own; the two after it, the same principal's
    // WRITE denial in the same realm within a minute, are counted into one
    // record when the minute ends (remediation plan M28). A write refused as
    // a read would be a denial of another kind, and a record of its own here:
    // each kind's first is durable before its reply, so every first is on the
    // record by the time the last refusal has been answered.
    let denied = || -> Vec<String> {
        d.export()
            .lines()
            .filter(|l| l.contains("\"event\":\"denied\"") && l.contains("\"resource\":\"7/1\""))
            .map(str::to_string)
            .collect()
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while denied().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    // What the exporter has yet to write of the batch it has taken.
    std::thread::sleep(Duration::from_millis(500));
    let denials = denied();
    assert_eq!(denials.len(), 1, "the refused writes are not one WRITE denial and its count: {denials:?}");
    assert!(denials.iter().all(|l| l.contains("\"action\":\"WRITE\"")), "{denials:?}");
    // And the two after the first reached the trail, as repetitions counted
    // into its record: a path that stopped recording its denial would leave
    // the export just as it is. The counter only rises, so another test of
    // this file running beside this one can add to it, never take from it.
    let counted = engram_server::audit::counters::REPEATS_COUNTED.load(Ordering::Relaxed) - counted_before;
    assert!(counted >= 2, "only {counted} of the SET and SET += refusals reached the trail as repetitions");
    let rows = rows_of(&store, engram_key::Kind::NODE);
    assert!(
        !rows.iter().any(|(_, v)| v.windows(10).any(|w| w == b"salarymark")),
        "no value of the shredded property was written in the clear"
    );
    assert_eq!(ok(&mut dan, "MATCH (n:P) RETURN count(n)"), vec![vec![Value::Int(10)]], "the rows remain");
    let listed = ok(&mut tad, "SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1");
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!((listed[0][1].clone(), listed[0][7].clone()), (s("salary"), s("SHREDDED")), "{listed:?}");
}

#[test]
fn a_dropped_column_key_leaves_no_blind_rows() {
    let d = Dirs::new("shredblind");
    let (server, store) = serve_store(config(&d, ""));
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    staff(&mut tad);
    let mut dan = session(addr, "dan");
    for i in 0..30 {
        ok(&mut dan, &format!("CREATE (:P {{name: 'p{i}', email: 'p{i}@example.com'}})"));
    }
    ok(&mut tad, "CREATE COLUMN KEY pii ON GRAPH 7/1");
    ok(&mut tad, "ALTER PROPERTY email ON GRAPH 7/1 ENCRYPT WITH KEY pii MODE SEARCHABLE");
    ok(&mut dan, "CREATE (:P {name: 'later', email: 'later@example.com'})");
    let blind = rows_of(&store, engram_key::Kind::PROTECTED_INDEX_ENTRY).len();
    assert_eq!(blind, 31, "the control: one blind row per SEARCHABLE value");
    shred(addr, "pii");
    let left = rows_of(&store, engram_key::Kind::PROTECTED_INDEX_ENTRY);
    assert!(left.is_empty(), "{} blind rows of a shredded column remain: which rows share an email is still on disk", left.len());
}

/// A statement that meets a column key destroyed after its catalogue was
/// installed — here a write to `salary` once the key ring has destroyed its
/// key and before any catalogue says so, the state a `DROP COLUMN KEY …
/// CASCADE` is in between destroying the key and recording the shred — is
/// refused by name, as a write to a shredded property is: a client error
/// that names the property and says its key was destroyed. Never "keys
/// unavailable; retry", which a driver would retry for ever, and which would
/// open an outage on the operator's log for a key that is gone for good.
#[test]
fn a_statement_that_meets_a_destroyed_column_key_is_refused_by_name_not_told_to_retry() {
    let d = Dirs::new("destroyedkey");
    let (server, at_rest) = serve(config(&d, ""));
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    staff(&mut tad);
    ok(&mut tad, "CREATE COLUMN KEY hr ON GRAPH 7/1");
    // Nothing holds a salary yet, so nothing has been sealed under the key.
    ok(&mut tad, "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr");
    let mut dan = session(addr, "dan");
    ok(&mut dan, "CREATE (:P {name: 'before'})");
    let hr = engram_crypto::KeyId::column(Realm(7), engram_key::Namespace(1), engram_crypto::KeyEpoch(engram_crypto::COLUMN_EPOCHS.start));
    at_rest.ring().destroy(hr, engram_server::unix_ms()).expect("the key destroyed");
    let (c, m) = refused(&mut dan, "CREATE (:P {name: 'after', salary: 'salarymarker-after'})");
    assert_eq!(c, FORBIDDEN, "a write under a destroyed column key was not refused by name: {m}");
    assert!(m.contains("`salary`") && m.contains("destroyed"), "the refusal names the property and its destroyed key: {m}");
    assert!(!m.contains("keys unavailable") && !m.contains("retry"), "told to retry a destroyed key: {m}");
    assert_eq!(ok(&mut dan, "MATCH (n:P) RETURN count(n)"), vec![vec![Value::Int(1)]], "nothing was written");
}

/// `DROP COLUMN KEY … CASCADE` approved while `ENCRYPT`'s backfill is still
/// running — the property PENDING, and the values the backfill has not yet
/// reached still in the clear — leaves none of them in the clear
/// (remediation plan H13). The key is gone, so nothing can encrypt them now:
/// left on disk, a later `ENCRYPT` under another key would seal them for its
/// `DECRYPT` holders, and a `DECRYPT FORCE` would hand them to every session.
/// The drop deletes them before it records the shred. Each session runs on
/// an engine worker of its own, so the approval does not wait behind the
/// `ENCRYPT` statement whose backfill it lands in.
///
/// The backfill is held before its second batch until the approval has
/// landed ([`BackfillHold`]). It once raced the approval with 40,000 values,
/// and on a host whose other work held up to two thirds of its cores the
/// backfill finished first, and there was nothing left in the clear to shred
/// (ledger L-1670).
#[test]
fn a_shred_during_a_backfill_leaves_no_plaintext_value() {
    // More values than a batch of the backfill rewrites, so the hold before
    // the second leaves most of them in the clear.
    const N: i64 = 2_000;
    let d = Dirs::new("shredbackfill");
    let sec = config(&d, "");
    let (store, _ring) = sealed_store(&sec);
    plaintext_salaries(&store, Realm(7), N);
    assert_eq!(salaries_in_the_clear(&store), N as usize, "the control: the scan finds every salary in the clear");
    let hold = BackfillHold::new();
    let server = boot_on_workers(store.clone(), sec, 8, Some(hold.configure()));
    // After the server, so it is dropped first: a failure while the batch
    // is held lets it go before the server is stopped.
    let _let_go = hold.released_on_drop();
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    staff(&mut tad);
    ok(&mut tad, "CREATE COLUMN KEY hr ON GRAPH 7/1");
    // The drop is asked for before the ENCRYPT, and approved while its
    // backfill is held before its second batch.
    let mut kate = session(addr, "kate");
    let rows = ok(&mut kate, "DROP COLUMN KEY hr ON GRAPH 7/1 CASCADE");
    let Value::Str(id) = rows[0][0].clone() else { panic!("{rows:?}") };
    let mut omar = session(addr, "omar");
    let encrypt = std::thread::spawn(move || run(&mut tad, "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr"));
    assert!(hold.reached(Duration::from_secs(60)), "the backfill never came to its second batch");
    assert!(!encrypt.is_finished(), "the ENCRYPT answered while its backfill was held");
    let left = salaries_in_the_clear(&store);
    assert!(
        0 < left && left < N as usize,
        "the precondition: the backfill is under way, its first batch encrypted and the rest in the clear: {left} of {N} in the clear"
    );
    let approved = ok(&mut omar, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(approved[0][1], s("executed"), "{approved:?}");
    hold.release();
    let encrypted = encrypt.join().expect("the ENCRYPT's session");
    // The drop landed inside the backfill, which stopped with the values it
    // had not reached still in the clear — at the key the drop destroyed
    // first, or at the shredded state it installed next.
    let (_, m) = encrypted.expect_err("the backfill went on past the drop that landed inside it");
    assert!(
        m.contains("`salary`") && (m.contains("destroyed") || m.contains("shredded")),
        "the backfill was stopped by the drop: {m}"
    );

    let left = salaries_in_the_clear(&store);
    assert_eq!(left, 0, "{left} salaries the backfill never reached are left in the clear on disk under a destroyed key");
    let listed = ok(&mut omar, "SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1");
    assert_eq!(
        listed.iter().map(|r| (r[1].clone(), r[6].clone(), r[7].clone())).collect::<Vec<_>>(),
        vec![(s("salary"), Value::Int(0), s("SHREDDED"))],
        "{listed:?}"
    );
    let mut dan = session(addr, "dan");
    assert_eq!(ok(&mut dan, "MATCH (n:P) RETURN count(n)"), vec![vec![Value::Int(N)]], "the rows remain");
}

/// A catalogue row as a directory that has not yet settled its rows keys it:
/// the boot moves it under the key a statement computes.
fn planted(row: &engram_authz::CatalogueRow) -> engram_store::SystemWrite {
    let mut h = blake3::Hasher::new();
    h.update(b"engram-catalogue-v1");
    h.update(&[0]);
    h.update(&row.identity());
    engram_store::SystemWrite::Put {
        kind: row.kind(),
        partition: engram_key::Partition(0),
        body: h.finalize().as_bytes()[..16].to_vec(),
        value: engram_store::StoredValue::Plain(row.encode()),
    }
}

/// What a stop in the middle of `ENCRYPT` leaves — the property PENDING in
/// the catalogue and its values still in the clear on disk — is finished by
/// the next boot, and once it is, every value is encrypted and opens for
/// DECRYPT. The boot's backfill of these few values finishes before the
/// first look, so what a session reads while a column is PENDING is
/// `a_backfill_that_cannot_finish_leaves_its_property_pending_and_withheld`'s
/// to show.
#[test]
fn a_pending_backfill_is_finished_by_the_next_boot() {
    use engram_authz::{AUTHZ_NS, CatalogueRow, ColumnPhase};
    const N: i64 = 400;
    let d = Dirs::new("resume");
    let sec = config(&d, "");
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let at_rest = AtRest::new(Arc::clone(&ring), Arc::new(engram_server::unix_ms));
    let store = Store::with_at_rest(at_rest);
    // The graph as the interrupted ENCRYPT left it: written in the clear,
    // its column key made, and the catalogue saying PENDING.
    {
        let g = engram_graph::Graph::new(store.clone(), Realm(7), Namespace(1));
        for i in 0..N {
            let props = [
                ("name".to_string(), s(&format!("p{i}"))),
                ("salary".to_string(), s(&format!("salarymarker-{i}"))),
            ]
            .into_iter()
            .collect();
            g.create_node(&["P".to_string()], &props).expect("create");
        }
    }
    let now = engram_server::unix_ms();
    ring.provision(Realm(7), now).expect("tenant key");
    let k = ring.create_column_key(Realm(7), now).expect("column key");
    let mut reg = engram_store::NamespaceRegistry::new();
    reg.declare(AUTHZ_NS, engram_store::NamespaceRole::System).expect("declare");
    let cap = reg.mint_system_write().expect("the one capability");
    let rows = [
        CatalogueRow::ColumnKey {
            realm: Realm(7),
            ns: Namespace(1),
            name: "hr".into(),
            generations: vec![k.epoch.0],
        },
        CatalogueRow::EncryptedProperty {
            realm: Realm(7),
            ns: Namespace(1),
            property: "salary".into(),
            searchable: false,
            key: "hr".into(),
            audit_reads: false,
            state: ColumnPhase::Pending,
        },
    ];
    engram_store::system_commit(&store, &reg, &cap, AUTHZ_NS, rows.iter().map(planted).collect()).expect("planted");
    let plaintext = |st: &Store| {
        rows_of(st, engram_key::Kind::NODE)
            .iter()
            .filter(|(_, v)| v.windows(12).any(|w| w == b"salarymarker"))
            .count()
    };
    assert_eq!(plaintext(&store), N as usize, "the control: every value is in the clear");

    // The next boot.
    let kept = store.clone();
    let server = boot(store, sec);
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    staff(&mut tad);
    ok(&mut tad, "GRANT DECRYPT ON GRAPH 7/1 PROPERTIES salary TO payroll");
    let mut dan = session(addr, "dan");
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut looks = 0;
    loop {
        // Whatever the backfill has reached, a member without DECRYPT reads
        // none of it.
        for row in ok(&mut dan, "MATCH (n:P) RETURN n") {
            assert!(!props_of(&row[0]).contains(&"salary".to_string()), "a session without DECRYPT read a salary: {row:?}");
        }
        let listed = ok(&mut tad, "SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1");
        assert_eq!(listed.len(), 1, "{listed:?}");
        let (left, state) = (listed[0][6].clone(), listed[0][7].clone());
        looks += 1;
        if state == s("ACTIVE") {
            assert_eq!(left, Value::Int(0), "an ACTIVE column has nothing awaiting its backfill");
            break;
        }
        assert_eq!(state, s("PENDING"), "{listed:?}");
        assert!(Instant::now() < deadline, "the boot never finished the backfill: still PENDING after {looks} looks, {left:?} values in the clear");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(plaintext(&kept), 0, "no value is left in the clear");
    let mut alice = session(addr, "alice");
    assert_eq!(ok(&mut alice, "MATCH (n:P) RETURN count(n.salary)"), vec![vec![Value::Int(N)]], "and every one opens for DECRYPT");
}

// ─── Boots over a catalogue a stop left behind ──────────────────────────────

/// A store sealed at rest under `sec`'s keys, and its key ring.
fn sealed_store(sec: &SecurityConfig) -> (Store, Arc<engram_crypto::KeyRing>) {
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let at_rest = AtRest::new(Arc::clone(&ring), Arc::new(engram_server::unix_ms));
    (Store::with_at_rest(at_rest), ring)
}

/// `rows` written into `store`'s security catalogue, as the next boot finds
/// them.
fn plant(store: &Store, rows: &[engram_authz::CatalogueRow]) {
    use engram_authz::AUTHZ_NS;
    let mut reg = engram_store::NamespaceRegistry::new();
    reg.declare(AUTHZ_NS, engram_store::NamespaceRole::System).expect("declare");
    let cap = reg.mint_system_write().expect("the one capability");
    engram_store::system_commit(store, &reg, &cap, AUTHZ_NS, rows.iter().map(planted).collect()).expect("planted");
}

/// Boot a server over `store` as it stands, stopped when it is dropped.
fn boot(store: Store, sec: SecurityConfig) -> Served {
    boot_on_workers(store, sec, 1, None)
}

/// [`boot`] with `workers` engine workers, every graph it builds configured
/// by `configure`: the server pins each connection to one worker in turn,
/// so up to that many sessions each run on a worker of their own, and one
/// session's long statement does not hold up another's.
fn boot_on_workers(
    store: Store,
    sec: SecurityConfig,
    workers: usize,
    configure: Option<engram_server::ConfigureGraph>,
) -> Served {
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        workers,
        configure_graph: configure,
        ..ServerConfig::default()
    };
    serve_until_dropped(move || (store, Realm(7), Namespace(1)), cfg)
}

/// A column rewrite held before its second batch: the first lands, and the
/// second waits until the test lets it go, so what the test does meanwhile
/// lands inside the rewrite, whatever the host's load (ledger L-1670). It
/// is armed on every graph the server builds ([`ServerConfig::configure_graph`])
/// at the rewrite's seam (`Graph::set_column_rewrite_hook_for_test`); the
/// batches it counts are every graph's, and only the second is held.
struct BackfillHold(Arc<(Mutex<Held>, Condvar)>);

/// Where a [`BackfillHold`] stands.
#[derive(Default)]
struct Held {
    /// The batches the seam has passed.
    batches: u32,
    /// Whether the second is waiting.
    held: bool,
    /// Whether the test has let it go.
    released: bool,
}

impl BackfillHold {
    fn new() -> BackfillHold {
        BackfillHold(Arc::new((Mutex::new(Held::default()), Condvar::new())))
    }

    /// What arms it on each graph the server builds.
    fn configure(&self) -> engram_server::ConfigureGraph {
        let shared = Arc::clone(&self.0);
        Arc::new(move |g: &engram_graph::Graph| hold_the_second_batch(g, Arc::clone(&shared)))
    }

    /// Whether a rewrite came to its second batch, and waits there, within
    /// `within`.
    fn reached(&self, within: Duration) -> bool {
        let (lock, turn) = &*self.0;
        let state = lock.lock().unwrap_or_else(|e| e.into_inner());
        let (state, _) = turn.wait_timeout_while(state, within, |s| !s.held).unwrap_or_else(|e| e.into_inner());
        state.held
    }

    /// Let the held batch go.
    fn release(&self) {
        let_go(&self.0);
    }

    /// What lets the held batch go when it is dropped. A test declares it
    /// after its server: locals are dropped in the reverse of their order,
    /// so a test that ends, or fails, holding a batch lets it go before its
    /// server is stopped, and no server thread is left waiting on a test
    /// that has gone. The hold itself cannot be what does it: made before
    /// the server it arms, it is dropped after it, and a server stopped
    /// while one of its workers waits here gives up on that worker after
    /// its grace and leaves it running.
    fn released_on_drop(&self) -> ReleasedOnDrop {
        ReleasedOnDrop(Arc::clone(&self.0))
    }
}

/// See [`BackfillHold::released_on_drop`].
struct ReleasedOnDrop(Arc<(Mutex<Held>, Condvar)>);

impl Drop for ReleasedOnDrop {
    fn drop(&mut self) {
        let_go(&self.0);
    }
}

/// Mark a [`BackfillHold`] released and wake the batch it holds.
fn let_go(hold: &(Mutex<Held>, Condvar)) {
    let (lock, turn) = hold;
    lock.lock().unwrap_or_else(|e| e.into_inner()).released = true;
    turn.notify_all();
}

/// Arm `g`'s column-rewrite seam: the first batch passes and arms it again,
/// the second waits for the test, and any after it passes.
fn hold_the_second_batch(g: &engram_graph::Graph, again: Arc<(Mutex<Held>, Condvar)>) {
    g.set_column_rewrite_hook_for_test(Some(Arc::new(move |g: &engram_graph::Graph| {
        let (lock, turn) = &*again;
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        state.batches += 1;
        match state.batches {
            1 => {
                drop(state);
                hold_the_second_batch(g, Arc::clone(&again));
            }
            2 => {
                state.held = true;
                turn.notify_all();
                // Bounded, so a test that never lets it go does not hold a
                // server's worker for ever.
                let _ = turn.wait_timeout_while(state, Duration::from_secs(60), |s| !s.released);
            }
            _ => {}
        }
    })));
}

/// `n` nodes `(:P {name, salary})` in graph `realm`/1, written in the clear.
fn plaintext_salaries(store: &Store, realm: Realm, n: i64) {
    let g = engram_graph::Graph::new(store.clone(), realm, Namespace(1));
    for i in 0..n {
        let props = [
            ("name".to_string(), s(&format!("p{i}"))),
            ("salary".to_string(), s(&format!("salarymarker-{i}"))),
        ]
        .into_iter()
        .collect();
        g.create_node(&["P".to_string()], &props).expect("create");
    }
}

/// How many of graph 7/1's node rows hold a salary in the clear.
fn salaries_in_the_clear(store: &Store) -> usize {
    rows_of(store, engram_key::Kind::NODE)
        .iter()
        .filter(|(_, v)| v.windows(12).any(|w| w == b"salarymarker"))
        .count()
}

/// `salary` encrypted under `key` in graph `realm`/1, as a catalogue row.
fn salary_row(realm: Realm, key: &str, state: engram_authz::ColumnPhase) -> engram_authz::CatalogueRow {
    engram_authz::CatalogueRow::EncryptedProperty {
        realm,
        ns: Namespace(1),
        property: "salary".into(),
        searchable: false,
        key: key.into(),
        audit_reads: false,
        state,
    }
}

/// SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1, looked at until `done` says it is
/// what the boot should have made it, or the deadline says it never became
/// that.
fn show_until(tad: &mut Stream, what: &str, done: impl Fn(&[Vec<Value>]) -> bool) -> Vec<Vec<Value>> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let listed = ok(tad, "SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1");
        if done(&listed) {
            return listed;
        }
        assert!(Instant::now() < deadline, "the boot never {what}: {listed:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A backfill the boot cannot finish — the generation its column key names
/// is not in the key table — leaves its property PENDING: SHOW says so, and
/// how many values still wait in the clear, and a session without DECRYPT
/// reads none of them.
#[test]
fn a_backfill_that_cannot_finish_leaves_its_property_pending_and_withheld() {
    use engram_authz::{CatalogueRow, ColumnPhase};
    const N: i64 = 50;
    let d = Dirs::new("stuck");
    let sec = config(&d, "");
    let (store, ring) = sealed_store(&sec);
    plaintext_salaries(&store, Realm(7), N);
    ring.provision(Realm(7), engram_server::unix_ms()).expect("tenant key");
    plant(
        &store,
        &[
            CatalogueRow::ColumnKey {
                realm: Realm(7),
                ns: Namespace(1),
                name: "hr".into(),
                generations: vec![engram_crypto::COLUMN_EPOCHS.start + 500],
            },
            salary_row(Realm(7), "hr", ColumnPhase::Pending),
        ],
    );
    let server = boot(store.clone(), sec);
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    staff(&mut tad);
    let mut dan = session(addr, "dan");
    for look in 0..3 {
        let listed = ok(&mut tad, "SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1");
        assert_eq!(
            listed.iter().map(|r| (r[1].clone(), r[6].clone(), r[7].clone())).collect::<Vec<_>>(),
            vec![(s("salary"), Value::Int(N), s("PENDING"))],
            "look {look}: {listed:?}"
        );
        let rows = ok(&mut dan, "MATCH (n:P) RETURN n");
        assert_eq!(rows.len(), N as usize, "the control: every row is read");
        for row in rows {
            assert!(!props_of(&row[0]).contains(&"salary".to_string()), "a session without DECRYPT read a salary: {row:?}");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(salaries_in_the_clear(&store), N as usize, "nothing was rewritten");
}

/// What a stop in the middle of `DROP COLUMN KEY … CASCADE` leaves — every
/// generation of the key destroyed, and the catalogue not yet told — is
/// finished by the next boot: each property the key encrypted is SHREDDED,
/// its blind rows are gone, the values a PENDING column's backfill never
/// reached are removed rather than left in the clear, and a write is
/// refused by name.
#[test]
fn a_column_shred_a_stop_interrupted_is_finished_by_the_next_boot() {
    use engram_authz::{CatalogueRow, ColumnPhase};
    const N: i64 = 40;
    let d = Dirs::new("shredresume");
    let sec = config(&d, "");
    let (store, ring) = sealed_store(&sec);
    let now = engram_server::unix_ms();
    ring.provision(Realm(7), now).expect("tenant key");
    let k = ring.create_column_key(Realm(7), now).expect("column key");
    {
        // `email` encrypted and SEARCHABLE under the key, with its blind
        // rows; `salary` written in the clear, its ENCRYPT never backfilled.
        let g = engram_graph::Graph::new(store.clone(), Realm(7), Namespace(1));
        let mut cat = engram_graph::ColumnCatalog::default();
        cat.columns.insert(
            "email".into(),
            engram_graph::ColumnDef {
                mode: engram_crypto::column::Mode::Searchable,
                keys: vec![k],
                audit_reads: false,
                state: engram_graph::ColumnPhase::Active,
            },
        );
        g.set_columns(cat).expect("columns");
        for i in 0..N {
            let props = [
                ("name".to_string(), s(&format!("p{i}"))),
                ("email".to_string(), s(&format!("p{i}@example.com"))),
                ("salary".to_string(), s(&format!("salarymarker-{i}"))),
            ]
            .into_iter()
            .collect();
            g.create_node(&["P".to_string()], &props).expect("create");
        }
    }
    assert_eq!(rows_of(&store, engram_key::Kind::PROTECTED_INDEX_ENTRY).len(), N as usize, "the control: the blind rows");
    ring.destroy(k, now).expect("the DROP destroyed the key");
    plant(
        &store,
        &[
            CatalogueRow::ColumnKey {
                realm: Realm(7),
                ns: Namespace(1),
                name: "hr".into(),
                generations: vec![k.epoch.0],
            },
            CatalogueRow::EncryptedProperty {
                realm: Realm(7),
                ns: Namespace(1),
                property: "email".into(),
                searchable: true,
                key: "hr".into(),
                audit_reads: false,
                state: ColumnPhase::Active,
            },
            salary_row(Realm(7), "hr", ColumnPhase::Pending),
        ],
    );
    assert_eq!(salaries_in_the_clear(&store), N as usize, "the control: the salaries are in the clear");

    let server = boot(store.clone(), sec);
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    staff(&mut tad);
    let listed = show_until(&mut tad, "finished the shred", |listed| {
        listed.iter().all(|r| r[4] == Value::Int(0) && r[6] == Value::Int(0) && r[7] == s("SHREDDED"))
            && rows_of(&store, engram_key::Kind::PROTECTED_INDEX_ENTRY).is_empty()
    });
    assert_eq!(listed.len(), 2, "{listed:?}");
    assert_eq!(salaries_in_the_clear(&store), 0, "no value of a shredded property is left in the clear");
    let mut dan = session(addr, "dan");
    let (c, m) = refused(&mut dan, "CREATE (:P {name: 'after', salary: 'salarymarker-after'})");
    assert_eq!(c, FORBIDDEN, "{m}");
    assert!(m.contains("`salary`") && m.contains("destroyed"), "refused by name: {m}");
    assert_eq!(ok(&mut dan, "MATCH (n:P) RETURN count(n)"), vec![vec![Value::Int(N)]], "the rows remain");
}

/// A `DROP COLUMN KEY … CASCADE` a stop interrupted after it destroyed the
/// key, which the next boot finishes, is on the audit trail, naming the
/// graph and the key and counting the values left in the clear that it
/// deletes: the statement's own record said the key was to be destroyed,
/// and the boot's line in the server's log was the only word that its
/// properties were shredded. The record is the server's own — no session
/// acted it — filed under the realm whose key it was, and it is on the trail
/// before the boot goes on with the drop.
#[test]
fn a_drop_finished_at_boot_is_audited() {
    use engram_authz::{CatalogueRow, ColumnPhase};
    const N: i64 = 30;
    let d = Dirs::new("shredaudit");
    let sec = config(&d, "");
    let (store, ring) = sealed_store(&sec);
    // `salary`'s ENCRYPT never backfilled: its values are in the clear.
    plaintext_salaries(&store, Realm(7), N);
    let now = engram_server::unix_ms();
    ring.provision(Realm(7), now).expect("tenant key");
    let k = ring.create_column_key(Realm(7), now).expect("column key");
    ring.destroy(k, now).expect("the DROP destroyed the key");
    plant(
        &store,
        &[
            CatalogueRow::ColumnKey {
                realm: Realm(7),
                ns: Namespace(1),
                name: "hr".into(),
                generations: vec![k.epoch.0],
            },
            salary_row(Realm(7), "hr", ColumnPhase::Pending),
        ],
    );

    let server = boot(store.clone(), sec);
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    show_until(&mut tad, "finished the shred", |listed| {
        listed.iter().all(|r| r[4] == Value::Int(0) && r[6] == Value::Int(0) && r[7] == s("SHREDDED"))
    });
    assert_eq!(salaries_in_the_clear(&store), 0, "the control: the drop deleted the values in the clear");
    let text = wait_for_export(&d, "\"column_key\":\"hr\"");
    let recorded: Vec<&str> = text.lines().filter(|l| l.contains("\"column_key\":\"hr\"")).collect();
    assert_eq!(recorded.len(), 1, "one record of the drop: {recorded:?}");
    let line = recorded[0];
    assert!(
        line.contains(&format!("\"values_deleted\":{N},")),
        "the record counts the values in the clear the drop deletes: {line}"
    );
    assert!(line.contains("\"op\":\"destroy column key resumed at boot\""), "{line}");
    assert!(
        line.contains("\"key_realm\":7,\"namespace\":1,\"column_key\":\"hr\"") && line.contains("\"realm\":7,"),
        "the record names the graph and the key, under the key's realm: {line}"
    );
    assert!(!line.contains("\"actor\"") && !line.contains("\"connection\""), "the server's own record: {line}");
}

/// What an older release's `DROP COLUMN KEY … CASCADE` of a PENDING column
/// left — the property SHREDDED, and the values its backfill never reached
/// still in the clear — is removed by the next boot, so neither `ENCRYPT`
/// under a new key nor `DECRYPT FORCE` ever opens a value that was shredded.
#[test]
fn a_shredded_value_left_in_the_clear_never_opens_again() {
    use engram_authz::ColumnPhase;
    const N: i64 = 30;
    let d = Dirs::new("shredleft");
    let sec = config(&d, "");
    let (store, ring) = sealed_store(&sec);
    plaintext_salaries(&store, Realm(7), N);
    ring.provision(Realm(7), engram_server::unix_ms()).expect("tenant key");
    plant(&store, &[salary_row(Realm(7), "hr", ColumnPhase::Shredded)]);

    let server = boot(store.clone(), sec);
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    staff(&mut tad);
    show_until(&mut tad, "removed the shredded values left in the clear", |listed| {
        listed.len() == 1 && listed[0][6] == Value::Int(0) && listed[0][7] == s("SHREDDED")
    });
    assert_eq!(salaries_in_the_clear(&store), 0, "no shredded value is left in the clear");

    // Encrypted afresh under a new key, the property opens nothing that was
    // shredded for a DECRYPT session.
    ok(&mut tad, "CREATE COLUMN KEY k2 ON GRAPH 7/1");
    let rows = ok(&mut tad, "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY k2");
    assert_eq!(rows[0][3], Value::Int(0), "no value was there to encrypt: {rows:?}");
    ok(&mut tad, "GRANT DECRYPT ON GRAPH 7/1 PROPERTIES salary TO payroll");
    let mut alice = session(addr, "alice");
    assert_eq!(ok(&mut alice, "MATCH (n:P) RETURN count(n.salary)"), vec![vec![Value::Int(0)]]);
    // Nor, returned to plaintext, for everyone.
    let rows = ok(&mut tad, "ALTER PROPERTY salary ON GRAPH 7/1 DECRYPT FORCE");
    let Value::Str(id) = rows[0][0].clone() else { panic!("{rows:?}") };
    let mut kate = session(addr, "kate");
    ok(&mut kate, &format!("APPROVE REQUEST '{id}'"));
    let mut dan = session(addr, "dan");
    assert_eq!(ok(&mut dan, "MATCH (n:P) RETURN count(n.salary)"), vec![vec![Value::Int(0)]]);
    assert_eq!(ok(&mut dan, "MATCH (n:P) RETURN count(n)"), vec![vec![Value::Int(N)]], "the rows remain");
}

/// What a boot deletes of a shredded property's values left in the clear is
/// on the server's own audit trail before it deletes them (the remediation
/// plan's audit follow-ups), as the drop of a column key it goes on with is:
/// a record naming the graph and the property's key, under the key's realm,
/// counting the values. The boot only logged it.
#[test]
fn a_boot_deleting_shredded_values_left_in_the_clear_is_audited() {
    use engram_authz::ColumnPhase;
    const N: i64 = 30;
    let d = Dirs::new("shredleftaudit");
    let sec = config(&d, "");
    let (store, ring) = sealed_store(&sec);
    plaintext_salaries(&store, Realm(7), N);
    ring.provision(Realm(7), engram_server::unix_ms()).expect("tenant key");
    plant(&store, &[salary_row(Realm(7), "hr", ColumnPhase::Shredded)]);

    let server = boot(store.clone(), sec);
    let addr = server.addr;
    let mut tad = session(addr, "tad");
    staff(&mut tad);
    show_until(&mut tad, "removed the shredded values left in the clear", |listed| {
        listed.len() == 1 && listed[0][6] == Value::Int(0) && listed[0][7] == s("SHREDDED")
    });
    assert_eq!(salaries_in_the_clear(&store), 0, "the control: the boot deleted the values left in the clear");
    let text = wait_for_export(&d, "\"op\":\"delete shredded values at boot\"");
    let recorded: Vec<&str> = text.lines().filter(|l| l.contains("\"op\":\"delete shredded values at boot\"")).collect();
    assert_eq!(recorded.len(), 1, "one record of the deletion: {recorded:?}");
    let line = recorded[0];
    assert!(line.contains(&format!("\"values_deleted\":{N},")), "the record counts the values it deletes: {line}");
    assert!(
        line.contains("\"key_realm\":7,\"namespace\":1,\"column_key\":\"hr\"") && line.contains("\"realm\":7,"),
        "the record names the graph and the property's key, under the key's realm: {line}"
    );
    assert!(!line.contains("\"actor\"") && !line.contains("\"connection\""), "the server's own record: {line}");
}

/// A graph whose encrypted properties cannot be installed — here, over a
/// store with no key ring — is not served: served without them, it would
/// hand every session the values its catalogue says to withhold.
#[test]
fn a_graph_whose_encrypted_properties_cannot_be_installed_is_not_served() {
    use engram_authz::{CatalogueRow, ColumnPhase};
    let d = Dirs::new("uninstallable");
    let sec = config(&d, "");
    let store = Store::new();
    plaintext_salaries(&store, Realm(8), 10);
    plant(
        &store,
        &[
            CatalogueRow::ColumnKey {
                realm: Realm(8),
                ns: Namespace(1),
                name: "hr".into(),
                generations: vec![engram_crypto::COLUMN_EPOCHS.start],
            },
            salary_row(Realm(8), "hr", ColumnPhase::Active),
        ],
    );
    let server = boot(store, sec);
    let addr = server.addr;
    let mut tess = session(addr, "tess");
    for q in ["CREATE ROLE staff FOR REALM 8", "GRANT READ ON REALM 8 TO staff", "GRANT ROLE staff TO USER 'bob'"] {
        ok(&mut tess, q);
    }
    // The control: a graph with nothing to install is served.
    let mut tad = session(addr, "tad");
    staff(&mut tad);
    session(addr, "alice");
    let (tag, f, mut bob) = try_logon(addr, "bob");
    if tag == 0x70 {
        let read = run(&mut bob, "MATCH (n:P) RETURN n");
        panic!("graph 8/1 was served without its encrypted properties: {read:?}");
    }
    assert_eq!(code_of(&f), "Neo.ClientError.Database.DatabaseNotFound", "{f:?}");
}
