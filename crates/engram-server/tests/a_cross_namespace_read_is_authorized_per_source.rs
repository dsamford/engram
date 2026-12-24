#![allow(clippy::disallowed_methods)]
//! Reading a shared corpus from a tenant's session over a real socket
//! (security milestone §7, F2): a curator fills a system namespace, a tenant
//! granted it reads it through `USE NAMESPACE`, a tenant not granted it is
//! refused and recorded, another tenant's namespace and an undeclared one are
//! refused with the same words, and a namespace declared by statement is
//! served — after its own grant — from then on and after a restart.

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
            "engram-srv-fed-{tag}-{}-{}",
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

/// The cast. The server's own graph is realm 7's namespace 1; namespace 5
/// is a system corpus and realm 8 has namespace 3. The server serves TLS,
/// as a deployment does, and the administrators administer over it with
/// `admin_step_up` off.
fn config(d: &Dirs) -> SecurityConfig {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.p("secrets/pw.phc"), format!("{phc}\n")).expect("write");
    let verifier = format!("'file:{}'", d.p("secrets/pw.phc").display());
    let mut text = format!(
        "[auth]\nadmin_step_up = false\n\n\
         {}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [[namespace]]\nrealm = 0\nnamespace = 5\nrole = \"system\"\n\
         [[namespace]]\nrealm = 8\nnamespace = 3\n\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:7\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"write\"\nresource = \"realm:7\"\n\
         [[auth.role]]\nname = \"drugs\"\n\
         [[auth.grant]]\nrole = \"drugs\"\naction = \"read\"\nresource = \"namespace:0/5\"\n\
         [[auth.role]]\nname = \"curator\"\n\
         [[auth.grant]]\nrole = \"curator\"\naction = \"read\"\nresource = \"realm:0\"\n\
         [[auth.grant]]\nrole = \"curator\"\naction = \"write\"\nresource = \"realm:0\"\n\
         [[auth.role]]\nname = \"schema0\"\n\
         [[auth.grant]]\nrole = \"schema0\"\naction = \"schema_write\"\nresource = \"realm:0\"\n\
         [[auth.role]]\nname = \"schema7\"\n\
         [[auth.grant]]\nrole = \"schema7\"\naction = \"schema_write\"\nresource = \"realm:7\"\n\
         [[auth.role]]\nname = \"eight\"\n\
         [[auth.grant]]\nrole = \"eight\"\naction = \"read\"\nresource = \"realm:8\"\n\
         [[auth.grant]]\nrole = \"eight\"\naction = \"write\"\nresource = \"realm:8\"\n",
        pki().tls_section(),
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        lit(&d.p("export/audit.jsonl")),
    );
    for (who, realms, roles) in [
        ("curator", "[0]", "[\"curator\"]"),
        ("keeper", "[0]", "[\"curator\", \"schema0\"]"),
        ("ada", "[7]", "[\"reader\", \"drugs\", \"schema7\"]"),
        ("alice", "[7]", "[\"reader\", \"drugs\"]"),
        ("carl", "[7]", "[\"reader\"]"),
        ("bob", "[8]", "[\"eight\"]"),
        ("dana", "[7, 8]", "[\"reader\", \"eight\"]"),
        ("sam", "[]", "[\"server_admin\"]"),
        ("sec", "[]", "[\"security_admin\"]"),
    ] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {verifier}\nrealms = {realms}\nroles = {roles}\n"
        ));
    }
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

fn serve(sec: SecurityConfig, store: Store) -> SocketAddr {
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

#[test]
fn a_cross_namespace_read_is_authorized_per_source() {
    let d = Dirs::new("one");
    let store = Store::new();
    let addr = serve(config(&d), store.clone());

    // The curator fills the shared corpus; tenants fill their own.
    let mut curator = session(addr, "curator", Some(5));
    ok(&mut curator, "CREATE (:Caraway {code: 'A', name: 'aspirin'}), (:Caraway {code: 'B', name: 'bupivacaine'})");
    let mut alice = session(addr, "alice", None);
    ok(&mut alice, "CREATE (:Islet {name: 'ann', drug: 'A'})");
    let mut bob = session(addr, "bob", Some(3));
    ok(&mut bob, "CREATE (:Secret {v: 'eight'})");

    // Granted the corpus, a tenant reads it — each drug a peer, its element
    // id naming namespace 5.
    let rows = ok(
        &mut alice,
        "MATCH (p:Islet) WITH p.name AS who, p.drug AS code \
         CALL (code) { USE NAMESPACE 5 MATCH (d:Caraway {code: code}) RETURN d } \
         RETURN who, d.name, elementId(d)",
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][..2], [s("ann"), s("aspirin")]);
    let Value::Str(eid) = &rows[0][2] else {
        panic!("an element id: {rows:?}");
    };
    assert!(eid.starts_with("n:5:"), "{eid}");
    let (_, raws) = run(&mut alice, "USE NAMESPACE 5 MATCH (d:Caraway {code: 'A'}) RETURN d").expect("read");
    let wire = String::from_utf8_lossy(&raws[0]).to_string();
    assert!(wire.contains(eid.as_str()), "the node on the wire carries {eid}: {wire:?}");

    // Not granted it, a tenant is refused, and the denial is on the record.
    let mut carl = session(addr, "carl", None);
    let (code, message) = refused(&mut carl, "USE NAMESPACE 5 MATCH (d:Caraway) RETURN count(d)");
    assert_eq!(code, FORBIDDEN, "{message}");
    assert!(message.contains("not open"), "{message}");
    let text = wait_for_export(&d, "0/5");
    assert!(text.lines().any(|l| l.contains("\"event\":\"denied\"") && l.contains("0/5")), "{text}");

    // Another tenant's namespace, an undeclared one, and the server's own:
    // the same words, whichever it is.
    for ns in [3u32, 9, 0xFFFF_FFFC] {
        let (code, m) = refused(&mut alice, &format!("USE NAMESPACE {ns} MATCH (x) RETURN count(x)"));
        assert_eq!((code.as_str(), m.clone()), (FORBIDDEN, format!("namespace {ns} is not open to this session")));
    }
    // The store's layer, alone: dana may read realm 8 — her policy says so —
    // but a session of realm 7 reads realm 7's namespaces and shared ones,
    // never another tenant's, whatever the policy would allow.
    let mut dana = session_with(addr, "dana", &[("realm", Value::Int(7))]);
    assert_eq!(ok(&mut dana, "MATCH (p:Islet) RETURN count(p)"), vec![vec![Value::Int(1)]], "bound to realm 7");
    let (code, m) = refused(&mut dana, "USE NAMESPACE 3 MATCH (x:Secret) RETURN x.v");
    assert_eq!((code.as_str(), m.as_str()), (FORBIDDEN, "namespace 3 is not open to this session"));
    // A read writes nothing, whoever asks.
    let (code, _) = refused(&mut alice, "CALL { USE NAMESPACE 5 MATCH (d:Caraway) SET d.x = 1 RETURN d.code AS c } RETURN c");
    assert_eq!(code, FORBIDDEN);
    assert_eq!(ok(&mut curator, "MATCH (d:Caraway) WHERE d.x IS NOT NULL RETURN count(d)"), vec![vec![Value::Int(0)]]);

    // A namespace declared by statement — by a server administrator only.
    let mut sam = session(addr, "sam", None);
    let (code, _) = refused(&mut alice, "CREATE NAMESPACE 6 AS SYSTEM");
    assert_eq!(code, FORBIDDEN);
    ok(&mut sam, "CREATE NAMESPACE 6 AS SYSTEM");
    let (code, m) = refused(&mut sam, "CREATE NAMESPACE 5 AS SYSTEM");
    assert!(m.contains("already declared"), "{code}: {m}");
    let listed = ok(&mut sam, "SHOW NAMESPACES");
    assert!(listed.contains(&vec![Value::Int(0), Value::Int(6), s("system"), s("live")]), "{listed:?}");
    let mut curator6 = session(addr, "curator", Some(6));
    ok(&mut curator6, "CREATE (:Unit {name: 'mg'})");
    // Served, and still not read without a grant of its own.
    let (code, _) = refused(&mut alice, "USE NAMESPACE 6 MATCH (u:Unit) RETURN u.name");
    assert_eq!(code, FORBIDDEN, "a grant on namespace 5 read namespace 6");
    let mut sec = session(addr, "sec", None);
    ok(&mut sec, "GRANT READ ON GRAPH 0/6 TO drugs");
    assert_eq!(ok(&mut alice, "USE NAMESPACE 6 MATCH (u:Unit) RETURN u.name"), vec![vec![s("mg")]]);
    wait_for_export(&d, "CREATE NAMESPACE");

    // A restart over the same store replays the declaration and the grant.
    let d2 = Dirs::new("two");
    let addr2 = serve(config(&d2), store);
    let mut alice2 = session(addr2, "alice", None);
    assert_eq!(ok(&mut alice2, "USE NAMESPACE 6 MATCH (u:Unit) RETURN u.name"), vec![vec![s("mg")]]);
}

/// One namespace number declared by statement as an overlay of two realms is
/// declared for both after a restart (the namespace lifecycle's follow-up):
/// the registry keeps a tenant's overlay by its realm and its number, and the
/// catalogue kept its row by the number alone, so the second realm's
/// declaration replaced the first's row, and a restart served only the
/// second.
#[test]
fn a_namespace_declared_for_two_realms_by_statement_is_declared_for_both_after_a_restart() {
    let d = Dirs::new("two-realms");
    let store = Store::new();
    let addr = serve(config(&d), store.clone());
    let mut sam = session(addr, "sam", None);
    ok(&mut sam, "CREATE NAMESPACE 2 AS OVERLAY FOR REALM 7");
    ok(&mut sam, "CREATE NAMESPACE 2 AS OVERLAY FOR REALM 8");
    let declared = |rows: Vec<Vec<Value>>| -> Vec<Value> {
        let mut realms: Vec<Value> = rows.into_iter().filter(|r| r[1] == Value::Int(2)).map(|r| r[0].clone()).collect();
        realms.sort_by_key(|v| match v {
            Value::Int(i) => *i,
            _ => i64::MAX,
        });
        realms
    };
    assert_eq!(
        declared(ok(&mut sam, "SHOW NAMESPACES")),
        vec![Value::Int(7), Value::Int(8)],
        "the control: namespace 2 is declared for both realms"
    );
    let d2 = Dirs::new("two-realms-again");
    let addr2 = serve(config(&d2), store);
    let mut sam2 = session(addr2, "sam", None);
    assert_eq!(
        declared(ok(&mut sam2, "SHOW NAMESPACES")),
        vec![Value::Int(7), Value::Int(8)],
        "a restart lost one realm's declaration of namespace 2"
    );
}

const INDEX_NOT_FOUND: &str = "Neo.ClientError.Schema.IndexNotFound";

/// A PLANNER HINT UNDER `USE NAMESPACE` IS LOOKED UP IN THE NAMESPACE ITS
/// MATCH READS (L-2124's re-review). Every hint of a statement was looked up
/// in the session's own graph, under its own scope, though the arm a `USE
/// NAMESPACE` opens runs on that namespace: a hinted read of the shared
/// corpus was refused when only the corpus held its index, as the platform's
/// would be, and answered when only the session's own graph did. Keeper
/// declares an index on the corpus, namespace 5, and ada one of her own on
/// another property: each hint is answered where its index is, as the whole
/// statement, in a `CALL` body and in a union's arm, and refused by name
/// where it is not.
#[test]
fn a_planner_hint_under_use_namespace_is_looked_up_in_the_namespace_it_reads() {
    let d = Dirs::new("hints");
    let addr = serve(config(&d), Store::new());
    let mut keeper = session(addr, "keeper", Some(5));
    ok(&mut keeper, "CREATE (:Caraway {code: 'A', name: 'aspirin'})");
    ok(&mut keeper, "CREATE INDEX drug_code FOR (d:Caraway) ON (d.code)");
    let mut ada = session(addr, "ada", None);
    ok(&mut ada, "CREATE (:Caraway {code: 'Z', name: 'zinc'})");
    ok(&mut ada, "CREATE INDEX own_drug_name FOR (d:Caraway) ON (d.name)");

    // Only namespace 5 holds `Drug(code)`.
    assert_eq!(
        ok(&mut ada, "USE NAMESPACE 5 MATCH (d:Caraway) USING INDEX d:Caraway(code) WHERE d.code = 'A' RETURN d.name"),
        vec![vec![s("aspirin")]]
    );
    assert_eq!(
        ok(
            &mut ada,
            "CALL { USE NAMESPACE 5 MATCH (d:Caraway) USING INDEX d:Caraway(code) WHERE d.code = 'A' RETURN d.name AS n } \
             RETURN n"
        ),
        vec![vec![s("aspirin")]]
    );
    let (code, m) = refused(&mut ada, "MATCH (d:Caraway) USING INDEX d:Caraway(code) RETURN d.name");
    assert_eq!(code, INDEX_NOT_FOUND, "a hint on the session's own graph was served by another's index: {m}");

    // Only the session's own graph holds `Drug(name)`.
    assert_eq!(ok(&mut ada, "MATCH (d:Caraway) USING INDEX d:Caraway(name) RETURN d.name"), vec![vec![s("zinc")]]);
    for q in [
        "USE NAMESPACE 5 MATCH (d:Caraway) USING INDEX d:Caraway(name) RETURN d.name",
        "CALL { USE NAMESPACE 5 MATCH (d:Caraway) USING INDEX d:Caraway(name) RETURN d.name AS n } RETURN n",
    ] {
        let (code, m) = refused(&mut ada, q);
        assert_eq!(code, INDEX_NOT_FOUND, "`{q}` was served by the session's own index: {m}");
        assert!(m.contains("USING INDEX d:Caraway(name)"), "`{q}` did not name its hint: {m}");
    }

    // A union's arms, each in the namespace it reads.
    let mut rows = ok(
        &mut ada,
        "USE NAMESPACE 5 MATCH (d:Caraway) USING INDEX d:Caraway(code) RETURN d.name AS n \
         UNION MATCH (d:Caraway) USING INDEX d:Caraway(name) RETURN d.name AS n",
    );
    rows.sort_by_key(|r| format!("{r:?}"));
    assert_eq!(rows, vec![vec![s("aspirin")], vec![s("zinc")]]);
}
