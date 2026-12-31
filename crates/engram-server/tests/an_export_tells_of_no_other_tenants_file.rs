#![allow(clippy::disallowed_methods)]
//! Exports of one server by two tenants under one name: neither is told of
//! the other's file, by a refusal or by anything else, nor where the server
//! keeps them. And what an earlier release left in the export directory
//! itself stays as it is and is told to nobody.

use std::collections::BTreeMap;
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

const SUCCESS: u8 = 0x70;

// ─── Wire ───────────────────────────────────────────────────────────────────

type Meta = BTreeMap<String, Value>;

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

/// `{db: name}`, or no extras at all.
fn db(name: Option<&str>) -> Pack {
    map(&name.map(|n| ("db", s(n))).into_iter().collect::<Vec<_>>())
}

struct Client<S>(S);

impl<S: Read + Write> Client<S> {
    /// A session on `sock`, of Bolt 5.8, logged on as `who`, whose home is
    /// the graph `home`.
    fn open(sock: S, who: Option<&str>, home: Option<(i64, i64)>) -> Client<S> {
        let mut c = Client(sock);
        let mut hello = vec![0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x08, 0x05];
        hello.extend([0u8; 12]);
        c.0.write_all(&hello).expect("handshake");
        let mut version = [0u8; 4];
        c.0.read_exact(&mut version).expect("version");
        assert_eq!(version, [0, 0, 8, 5], "Bolt 5.8");
        let home: Vec<(&str, Value)> = home.map(|(r, n)| vec![("realm", Value::Int(r)), ("namespace", Value::Int(n))]).unwrap_or_default();
        assert_eq!(c.ask(0x01, vec![map(&home)]).0, SUCCESS, "HELLO");
        c.log_on(who);
        c
    }

    fn log_on(&mut self, who: Option<&str>) {
        let credential: Vec<(&str, Value)> = who
            .map(|who| vec![("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])
            .unwrap_or_default();
        let (tag, said) = self.ask(0x6A, vec![map(&credential)]);
        assert_eq!(tag, SUCCESS, "LOGON of {who:?}: {said:?}");
    }

    fn send(&mut self, tag: u8, fields: Vec<Pack>) {
        let mut payload = Vec::new();
        engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
        let mut out = (payload.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&payload);
        out.extend_from_slice(&[0, 0]);
        self.0.write_all(&out).expect("send");
    }

    /// The next message, as it came.
    fn raw(&mut self) -> Vec<u8> {
        let mut payload = Vec::new();
        loop {
            let mut h = [0u8; 2];
            self.0.read_exact(&mut h).expect("chunk header");
            let size = u16::from_be_bytes(h) as usize;
            if size == 0 {
                if payload.is_empty() {
                    continue;
                }
                return payload;
            }
            let mut chunk = vec![0u8; size];
            self.0.read_exact(&mut chunk).expect("chunk");
            payload.extend_from_slice(&chunk);
        }
    }

    /// The next message: its tag, and its fields.
    fn next(&mut self) -> (u8, Vec<Pack>) {
        let Ok(Pack::Struct { tag, fields }) = Decoder::new(&self.raw()).decode() else {
            panic!("an undecodable message");
        };
        (tag, fields)
    }

    fn meta(&mut self) -> (u8, Meta) {
        let (tag, fields) = self.next();
        match fields.into_iter().next().and_then(|f| f.into_value().ok()) {
            Some(Value::Map(m)) => (tag, m),
            _ => (tag, Meta::new()),
        }
    }

    /// One message, and what it is answered with.
    fn ask(&mut self, tag: u8, fields: Vec<Pack>) -> (u8, Meta) {
        self.send(tag, fields);
        self.meta()
    }

    fn run(&mut self, name: Option<&str>, q: &str) -> (u8, Meta) {
        self.ask(0x10, vec![Pack::Value(s(q)), map(&[]), db(name)])
    }

    /// The records of stream `qid`, each whole, and what ended it.
    fn pull(&mut self, qid: i64) -> (Vec<Value>, Meta) {
        self.send(0x3F, vec![map(&[("n", Value::Int(-1)), ("qid", Value::Int(qid))])]);
        let mut rows = Vec::new();
        loop {
            let (tag, fields) = self.next();
            let first = fields.into_iter().next().and_then(|f| f.into_value().ok());
            match (tag, first) {
                (0x71, Some(Value::List(row))) => rows.push(Value::List(row)),
                (SUCCESS, Some(Value::Map(m))) => return (rows, m),
                other => panic!("a PULL is answered with {other:?}"),
            }
        }
    }

    /// `q` on `name`, run and read whole.
    fn all(&mut self, name: Option<&str>, q: &str) -> Vec<Value> {
        let (tag, said) = self.run(name, q);
        assert_eq!(tag, SUCCESS, "{q} on {name:?}: {said:?}");
        let Some(Value::Int(qid)) = said.get("qid") else {
            panic!("a RUN names its stream: {said:?}");
        };
        self.pull(*qid).0
    }
}

// ─── A server that seals at rest ────────────────────────────────────────────

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-exports-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "data", "export"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dir(root)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// A server of namespace 1 of realms 7 and 8, with an export directory: tad
/// and tess administer a realm each, and alice and bob use one each.
fn serve(d: &Dir) -> SocketAddr {
    engram_bolt::server::serve_databases_for_test(true);
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.0.join("conf/pw.phc"), format!("{phc}\n")).expect("write");
    let mut text = format!(
        "[auth]\nadmin_step_up = false\ndual_control = false\n\n{}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [export]\ndir = {}\n\n\
         [[namespace]]\nrealm = 8\nnamespace = 1\n",
        pki().tls_section(),
        lit(&d.0.join("conf/keystore")),
        lit(&d.0.join("conf/unlock")),
        lit(&d.0.join("audit")),
        lit(&d.0.join("beacons/beacons")),
        lit(&d.0.join("export/audit.jsonl")),
        lit(&d.0.join("exports")),
    );
    for (who, realms, roles) in [
        ("tad", "[7]", "[\"tenant_admin:7\"]"),
        ("tess", "[8]", "[\"tenant_admin:8\"]"),
        ("alice", "[7]", "[]"),
        ("bob", "[8]", "[]"),
    ] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = 'file:{}'\nrealms = {realms}\nroles = {roles}\n",
            d.0.join("conf/pw.phc").display()
        ));
    }
    let security = SecurityConfig::parse(&text).expect("the configuration parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(security)),
        read_timeout: Some(Duration::from_secs(30)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(7), Namespace(1)), cfg);
    });
    addr
}

fn connect(addr: SocketAddr, who: &str, home: Option<(i64, i64)>) -> Client<Stream> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(sock) => break sock,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    Client::open(sock, Some(who), home)
}

/// `q`, run by `who` at home: its records, or the refusal's message.
fn ask(addr: SocketAddr, who: &str, q: &str) -> Result<Vec<Value>, String> {
    let home = match who {
        "alice" => Some((7, 1)),
        "bob" => Some((8, 1)),
        _ => None,
    };
    let mut c = connect(addr, who, home);
    let (tag, said) = c.run(None, q);
    match (tag, said.get("qid"), said.get("message")) {
        (SUCCESS, Some(Value::Int(qid)), _) => Ok(c.pull(*qid).0),
        (_, _, Some(Value::Str(message))) => Err(message.clone()),
        other => panic!("{q}: {other:?}"),
    }
}

fn ok(addr: SocketAddr, who: &str, q: &str) -> Vec<Value> {
    ask(addr, who, q).unwrap_or_else(|e| panic!("{who}: {q}: {e}"))
}

const PEOPLE: &str = "CALL engram.export.file('P', 'people.jsonl', {cleartext: true}) YIELD rows RETURN rows";

#[test]
fn a_name_one_tenant_has_used_is_free_to_another() {
    let d = Dir::new();
    let addr = serve(&d);
    for (admin, realm, user, how_many) in [("tad", 7, "alice", 3), ("tess", 8, "bob", 5)] {
        ok(addr, admin, &format!("CREATE ROLE staff FOR REALM {realm}"));
        for right in ["READ", "WRITE", "EXPORT"] {
            ok(addr, admin, &format!("GRANT {right} ON GRAPH {realm}/1 TO staff"));
        }
        ok(addr, admin, &format!("GRANT ROLE staff FOR REALM {realm} TO USER '{user}'"));
        ok(addr, user, &format!("UNWIND range(1, {how_many}) AS i CREATE (:P {{n: i, of: 'realm {realm}'}})"));
    }
    let exports = d.0.join("exports");
    // As an earlier release left one, for whichever graph.
    std::fs::write(exports.join("people.jsonl"), "of before").expect("an old export");

    ok(addr, "alice", PEOPLE);
    let second = ask(addr, "bob", PEOPLE);
    assert!(second.is_ok(), "a tenant is told that another has an export of the name: {second:?}");
    for (at, lines, whose) in [("7/1", 5, "realm 7"), ("8/1", 7, "realm 8")] {
        let text = std::fs::read_to_string(exports.join(at).join("people.jsonl")).expect("the export, in its graph's folder");
        assert_eq!((text.lines().count(), text.matches(whose).count()), (lines, lines - 2), "{at}: {text}");
    }
    assert_eq!(std::fs::read_to_string(exports.join("people.jsonl")).expect("the old one"), "of before", "an old export was touched");

    // A second database of the namespace is a graph of its own too.
    ok(addr, "tad", "CREATE DATABASE harbor ON GRAPH 7/1");
    for right in ["READ", "WRITE", "EXPORT"] {
        ok(addr, "tad", &format!("GRANT {right} ON GRAPH 7/1 DATABASE harbor TO staff"));
    }
    let mut alice = connect(addr, "alice", Some((7, 1)));
    alice.all(Some("harbor"), "CREATE (:P {n: 1, of: 'harbor'})");
    let (tag, said) = alice.run(Some("harbor"), PEOPLE);
    assert_eq!(tag, SUCCESS, "a database is told that its home has an export of the name: {said:?}");
    let folders = std::fs::read_dir(exports.join("7")).expect("the realm's folder").count();
    assert_eq!(folders, 2, "a database's exports go to its home's folder");

    // Its own is named, and no path of the server's.
    let own = ask(addr, "alice", PEOPLE).expect_err("an export was written over");
    assert!(own.contains("people.jsonl") && own.contains("already"), "{own}");
    let root = d.0.file_name().expect("a name").to_string_lossy().into_owned();
    assert!(!own.contains(&root) && !own.contains("exports"), "a refused export tells of the server's disk: {own}");

    // What stands in the way of a folder is the log's to tell.
    std::fs::remove_dir_all(exports.join("8")).expect("bob's folder");
    std::fs::write(exports.join("8"), "in the way").expect("a file of the folder's name");
    let barred = ask(addr, "bob", PEOPLE).expect_err("there is no folder to export to");
    assert!(barred.contains("people.jsonl") && !barred.contains(&root), "a refused export tells of the server's disk: {barred}");
}

/// A database's exports go to a folder by its identity, which its tenant finds
/// in a listing, and never by the number nobody is told.
#[test]
fn a_databases_exports_are_found_by_its_identity() {
    let d = Dir::new();
    let addr = serve(&d);
    for q in ["CREATE DATABASE harbor ON GRAPH 7/1", "CREATE ROLE staff FOR REALM 7", "GRANT ROLE staff FOR REALM 7 TO USER 'alice'"] {
        ok(addr, "tad", q);
    }
    for right in ["READ", "WRITE", "EXPORT"] {
        for on in ["GRAPH 7/1", "GRAPH 7/1 DATABASE harbor"] {
            ok(addr, "tad", &format!("GRANT {right} ON {on} TO staff"));
        }
    }
    let mut alice = connect(addr, "alice", Some((7, 1)));
    alice.all(Some("harbor"), "CREATE (:P {n: 1})");
    alice.all(Some("harbor"), PEOPLE);
    let listed = alice.all(None, "SHOW DATABASES YIELD name, databaseID WHERE name = 'harbor' RETURN databaseID");
    let [Value::List(row)] = &listed[..] else {
        panic!("one database: {listed:?}");
    };
    let Some(Value::Str(id)) = row.first() else {
        panic!("an identity is a string: {row:?}");
    };
    let folders: Vec<String> = std::fs::read_dir(d.0.join("exports/7"))
        .expect("the realm's folder")
        .map(|e| e.expect("an entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(folders, std::slice::from_ref(id), "a database's exports are not where its tenant can say");
    assert!(d.0.join("exports/7").join(id).join("people.jsonl").is_file());
}
