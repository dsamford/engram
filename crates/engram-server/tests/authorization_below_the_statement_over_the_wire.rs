#![allow(clippy::disallowed_methods)]
//! Authorization below the statement over a real socket (security milestone
//! §4.5, step 9): a role granted only some labels sees only those nodes, a
//! denied property is absent from what a query returns and refused, on the
//! record, where a query would filter on it; and statements change both.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dirs(PathBuf);

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-below-{tag}-{}-{}",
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

/// The server serves TLS, as a deployment does, and the grants are made over
/// it with `admin_step_up` off.
fn config(d: &Dirs) -> SecurityConfig {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.p("secrets/pw.phc"), format!("{phc}\n")).expect("write");
    let verifier = format!("'file:{}'", d.p("secrets/pw.phc").display());
    let mut text = format!(
        "[auth]\nadmin_step_up = false\n\n\
         {}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [[auth.role]]\nname = \"writer\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"read\"\nresource = \"realm:7\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"write\"\nresource = \"realm:7\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"schema_write\"\nresource = \"realm:7\"\n\
         [[auth.role]]\nname = \"vaultless\"\nrealm = 7\n\
         [[auth.grant]]\nrole = \"vaultless\"\naction = \"read\"\nresource = \"realm:7\"\n\
         [[auth.grant]]\nrole = \"vaultless\"\neffect = \"deny\"\naction = \"read\"\nresource = \"label:7/1/Secret\"\n\
         [[auth.role]]\nname = \"people\"\nrealm = 7\n\
         [[auth.grant]]\nrole = \"people\"\naction = \"read\"\nresource = \"label:7/1/Person\"\n\
         [[auth.grant]]\nrole = \"people\"\naction = \"read\"\nresource = \"reltype:7/1/KNOWS\"\n\
         [[auth.role]]\nname = \"staff\"\nrealm = 7\n\
         [[auth.grant]]\nrole = \"staff\"\naction = \"read\"\nresource = \"realm:7\"\n\
         [[auth.grant]]\nrole = \"staff\"\neffect = \"deny\"\naction = \"read\"\nresource = \"property:7/1/salary\"\n",
        pki().tls_section(),
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        lit(&d.p("export/audit.jsonl")),
    );
    for (who, realms, roles) in [
        ("wes", "[7]", "[\"writer\"]"),
        ("pat", "[7]", "[\"people\"]"),
        ("sam", "[7]", "[\"staff\"]"),
        ("val", "[7]", "[\"vaultless\"]"),
        ("tad", "[7]", "[\"tenant_admin:7\"]"),
    ] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {verifier}\nrealms = {realms}\nroles = {roles}\n"
        ));
    }
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

fn serve(sec: SecurityConfig) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(7), Namespace(1)), cfg);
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

/// The next message: its tag, its fields, and its raw payload.
fn read_raw(sock: &mut impl Read) -> (u8, Vec<Value>, Vec<u8>) {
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
            let values = fields.into_iter().filter_map(|f| f.into_value().ok()).collect();
            return (tag, values, payload);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// A session of `who`, on namespace `ns` if one is named.
fn session(addr: SocketAddr, who: &str, ns: Option<i64>) -> Stream {
    let extras: Vec<(&str, Value)> = ns.map(|n| vec![("namespace", Value::Int(n))]).unwrap_or_default();
    session_with(addr, who, &extras)
}

/// A session of `who`, its `HELLO` naming `extras`.
fn session_with(addr: SocketAddr, who: &str, extras: &[(&str, Value)]) -> Stream {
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
    sock.write_all(&msg(0x01, vec![map(extras)])).expect("hello");
    assert_eq!(read_raw(&mut sock).0, 0x70, "HELLO");
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    let (tag, f, _) = read_raw(&mut sock);
    assert_eq!(tag, 0x70, "{who} logs on: {f:?}");
    sock
}

/// RUN + PULL: `Ok((records, raw record payloads))`, or `Err((code, message))`.
#[allow(clippy::type_complexity)]
fn run(sock: &mut Stream, q: &str) -> Result<(Vec<Vec<Value>>, Vec<Vec<u8>>), (String, String)> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f, _) = read_raw(sock);
    if tag != 0x70 {
        let text = |k: &str| match f.first() {
            Some(Value::Map(m)) => match m.get(k) {
                Some(Value::Str(c)) => c.clone(),
                _ => String::new(),
            },
            _ => String::new(),
        };
        let failure = (text("code"), text("message"));
        assert_eq!(read_raw(sock).0, 0x7E, "PULL after a failure is IGNORED");
        sock.write_all(&msg(0x0F, vec![])).expect("reset");
        assert_eq!(read_raw(sock).0, 0x70, "RESET");
        return Err(failure);
    }
    let (mut rows, mut raws) = (Vec::new(), Vec::new());
    loop {
        let (tag, f, raw) = read_raw(sock);
        match tag {
            0x71 => {
                rows.push(match f.into_iter().next() {
                    Some(Value::List(l)) => l.to_vec(),
                    _ => Vec::new(),
                });
                raws.push(raw);
            }
            0x70 => return Ok((rows, raws)),
            other => panic!("unexpected 0x{other:02X} while pulling {q}"),
        }
    }
}

fn ok(sock: &mut Stream, q: &str) -> Vec<Vec<Value>> {
    run(sock, q).unwrap_or_else(|(c, m)| panic!("{q}: {c}: {m}")).0
}

fn refused(sock: &mut Stream, q: &str) -> (String, String) {
    match run(sock, q) {
        Ok((rows, _)) => panic!("{q} was answered: {rows:?}"),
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

// ─── The test ───────────────────────────────────────────────────────────────

fn props_of(v: &Value) -> Vec<String> {
    match v {
        Value::Node { props, .. } => props.keys().cloned().collect(),
        other => panic!("not a node: {other:?}"),
    }
}

#[test]
fn authorization_below_the_statement_holds_over_the_wire() {
    let d = Dirs::new("one");
    let addr = serve(config(&d));
    let mut wes = session(addr, "wes", None);
    ok(
        &mut wes,
        "CREATE (ann:Person {name: 'ann', salary: 10}), (bob:Person {name: 'bob', salary: 20}), \
         (vault:Secret {name: 'vault'}), (acme:Company {name: 'acme'}), \
         (ann)-[:KNOWS]->(bob), (ann)-[:WORKS_AT]->(acme), (ann)-[:GUARDS]->(vault)",
    );

    // A role granted two labels' worth of the graph sees exactly that.
    let mut pat = session(addr, "pat", None);
    assert_eq!(ok(&mut pat, "MATCH (n) RETURN count(n)"), vec![vec![Value::Int(2)]], "the two people");
    assert_eq!(ok(&mut pat, "MATCH (n:Secret) RETURN count(n)"), vec![vec![Value::Int(0)]]);
    assert_eq!(ok(&mut pat, "MATCH ()-[r]->() RETURN type(r)"), vec![vec![s("KNOWS")]]);
    let (code, _) = refused(&mut pat, "CREATE (:Person {name: 'x'})");
    assert_eq!(code, FORBIDDEN, "a part of the graph is no grant to write it");

    // A role denied a property does not get it back, and a filter on it is
    // refused and recorded.
    let mut sam = session(addr, "sam", None);
    let rows = ok(&mut sam, "MATCH (n:Person {name: 'ann'}) RETURN n, n.salary");
    assert_eq!(props_of(&rows[0][0]), vec!["name".to_string()], "RETURN n");
    assert_eq!(rows[0][1], Value::Null, "n.salary");
    let (code, m) = refused(&mut sam, "MATCH (n:Person) WHERE n.salary > 15 RETURN n.name");
    assert_eq!(code, FORBIDDEN);
    assert!(m.contains("salary"), "{m}");
    // Pat's refused write is on the record already, so the wait is for the
    // refused read itself.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = wait_for_export(&d, "\"event\":\"denied\"");
        if text.lines().any(|l| l.contains("\"event\":\"denied\"") && l.contains("READ")) {
            break;
        }
        assert!(Instant::now() < deadline, "no refused read in the audit export:\n{text}");
        std::thread::sleep(Duration::from_millis(50));
    }
    // Everything else sam reads as before.
    assert_eq!(ok(&mut sam, "MATCH (n) RETURN count(n)"), vec![vec![Value::Int(4)]]);

    // Statements move both. The tenant's administrator grants the people
    // role a third label, and denies it a property; the next statement of an
    // open session is held to the new scope.
    let mut tad = session(addr, "tad", None);
    ok(&mut tad, "GRANT READ ON GRAPH 7/1 NODES Company TO people");
    ok(&mut tad, "DENY READ ON GRAPH 7/1 PROPERTIES name TO people");
    assert_eq!(ok(&mut pat, "MATCH (n) RETURN count(n)"), vec![vec![Value::Int(3)]], "and now the company");
    let rows = ok(&mut pat, "MATCH (n:Company) RETURN n.name");
    assert_eq!(rows, vec![vec![Value::Null]], "its name is denied");
    let (code, _) = refused(&mut pat, "MATCH (n) WHERE n.name = 'acme' RETURN n");
    assert_eq!(code, FORBIDDEN);
    // The writer, granted the whole graph, is held to nothing.
    let rows = ok(&mut wes, "MATCH (n {name: 'ann'}) RETURN n.salary");
    assert_eq!(rows, vec![vec![Value::Int(10)]]);
}

/// A PLANNER HINT ON WHAT A SESSION'S SCOPE HIDES IS REFUSED AS ONE NAMING
/// NO INDEX (ledger L-2124, remediation plan M8): `IndexNotFound`, whether
/// or not the index exists, so the hint tells the session nothing its
/// `SHOW INDEXES` would not. The scope that hides a label alone, its types
/// unrestricted, is the one a check judging both dimensions let through: a
/// hint on the hidden label passed as a type the scope does not hide.
#[test]
fn a_planner_hint_on_what_the_scope_hides_is_answered_as_naming_no_index() {
    const NOT_FOUND: &str = "Neo.ClientError.Schema.IndexNotFound";
    let d = Dirs::new("hint");
    let addr = serve(config(&d));
    let mut wes = session(addr, "wes", None);
    for ddl in [
        "CREATE INDEX ix_secret_code FOR (n:Secret) ON (n.code)",
        "CREATE INDEX ix_person_name FOR (n:Person) ON (n.name)",
        "CREATE INDEX ix_person_salary FOR (n:Person) ON (n.salary)",
        "CREATE CONSTRAINT c_secret_id FOR (n:Secret) REQUIRE n.id IS UNIQUE",
    ] {
        ok(&mut wes, ddl);
    }
    ok(&mut wes, "CREATE (:Person {name: 'ann', salary: 10}), (:Secret {code: 'c1', id: 1})");
    let secret_code = "MATCH (n:Secret) USING INDEX n:Secret(code) RETURN count(n)";
    let secret_id = "MATCH (n:Secret) USING INDEX n:Secret(id) RETURN count(n)";
    let secret_other = "MATCH (n:Secret) USING INDEX n:Secret(other) RETURN count(n)";
    let person_name = "MATCH (n:Person) USING INDEX n:Person(name) RETURN count(n)";
    let person_salary = "MATCH (n:Person) USING INDEX n:Person(salary) RETURN count(n)";
    // Unscoped, every index held is answered and a missing one refused.
    for q in [secret_code, secret_id, person_name, person_salary] {
        assert_eq!(ok(&mut wes, q), vec![vec![Value::Int(1)]], "{q}");
    }
    let (code, m) = refused(&mut wes, secret_other);
    assert_eq!(code, NOT_FOUND, "a missing index: {m}");
    // A session whose scope hides the label: its indexes and its
    // constraint's are answered as the missing one is.
    let mut val = session(addr, "val", None);
    for q in [secret_code, secret_id, secret_other] {
        let (code, m) = refused(&mut val, q);
        assert_eq!(code, NOT_FOUND, "{q} under a scope hiding Secret: {m}");
    }
    assert_eq!(ok(&mut val, person_name), vec![vec![Value::Int(1)]], "what the scope shows");
    // A session denied a property: the index on it is answered as missing.
    let mut sam = session(addr, "sam", None);
    let (code, m) = refused(&mut sam, person_salary);
    assert_eq!(code, NOT_FOUND, "{person_salary} under a scope denying salary: {m}");
    assert_eq!(ok(&mut sam, person_name), vec![vec![Value::Int(1)]], "what the scope shows");
}
