#![allow(clippy::disallowed_methods)]
//! A database's name is its tenant's text. Its own realm's administrator is
//! told it, and nobody who runs the server or administers another realm is:
//! not by what runs, by who holds what, by what waits for a second principal,
//! nor by the audit record. Such a one is told whose it is.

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

    fn begin(&mut self, name: Option<&str>) -> (u8, Meta) {
        self.ask(0x11, vec![db(name)])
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
            "engram-srv-names-{}-{}",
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

/// A server of namespace 1 of realms 7 and 8: tad and tess administer one
/// each, and alice and bob use one each. sam runs the server, sec reviews
/// what is granted, kate holds the keys, and max runs the server and
/// administers realm 7.
fn serve(d: &Dir) -> SocketAddr {
    engram_bolt::server::serve_databases_for_test(true);
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.0.join("conf/pw.phc"), format!("{phc}\n")).expect("write");
    let mut text = format!(
        "[auth]\nadmin_step_up = false\ndual_control = true\n\n{}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [[namespace]]\nrealm = 8\nnamespace = 1\n",
        pki().tls_section(),
        lit(&d.0.join("conf/keystore")),
        lit(&d.0.join("conf/unlock")),
        lit(&d.0.join("audit")),
        lit(&d.0.join("beacons/beacons")),
        lit(&d.0.join("export/audit.jsonl")),
    );
    for (who, realms, roles) in [
        ("sam", "[]", "[\"server_admin\"]"),
        ("sec", "[]", "[\"security_admin\"]"),
        ("kate", "[]", "[\"key_admin\"]"),
        ("max", "[7]", "[\"server_admin\", \"tenant_admin:7\"]"),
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

/// What the server says in its log.
#[derive(Default)]
struct Lines(std::sync::Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _: engram_observe::log::Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// `q`'s records for `who`, written out.
fn told(addr: SocketAddr, who: &str, q: &str) -> String {
    format!("{:?}", connect(addr, who, None).all(None, q))
}

#[test]
fn only_its_own_realm_is_told_a_databases_name() {
    let lines = Arc::new(Lines::default());
    engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
    let d = Dir::new();
    let addr = serve(&d);
    for (admin, realm, name, user) in [("tad", 7, "harbor", "alice"), ("tess", 8, "quarry", "bob")] {
        let mut admin = connect(addr, admin, None);
        for q in [
            format!("CREATE DATABASE {name} ON GRAPH {realm}/1"),
            format!("CREATE ROLE clerks{realm} FOR REALM {realm}"),
            format!("GRANT READ ON GRAPH {realm}/1 TO clerks{realm}"),
            format!("GRANT READ ON GRAPH {realm}/1 DATABASE {name} TO clerks{realm}"),
            format!("GRANT ROLE clerks{realm} FOR REALM {realm} TO USER '{user}'"),
        ] {
            admin.all(None, &q);
        }
    }
    let mut alice = connect(addr, "alice", Some((7, 1)));
    let mut bob = connect(addr, "bob", Some((8, 1)));
    assert_eq!(alice.begin(Some("harbor")).0, SUCCESS);
    assert_eq!(bob.begin(Some("quarry")).0, SUCCESS);
    // Each drop waits for a second principal.
    connect(addr, "tad", None).all(None, "DROP DATABASE harbor ON GRAPH 7/1");
    connect(addr, "tess", None).all(None, "DROP DATABASE quarry ON GRAPH 8/1");

    let running = "SHOW TRANSACTIONS YIELD database, transactionId, username WHERE username IN ['alice', 'bob']";
    for (who, q) in [("sam", running), ("sec", "SHOW PRIVILEGES"), ("kate", "SHOW REQUESTS")] {
        let said = told(addr, who, q);
        assert!(!said.contains("harbor") && !said.contains("quarry"), "{who} is told a database's name by {q}: {said}");
    }
    let said = told(addr, "sam", running);
    for whose in ["a database of realm 7, namespace 1", "a database of realm 8, namespace 1"] {
        assert!(said.contains(whose), "whoever runs the server is not told whose a database is: {said}");
    }
    assert!(told(addr, "sec", "SHOW PRIVILEGES").contains("graph 7/1 databaseID "));
    let asked = told(addr, "kate", "SHOW REQUESTS");
    for whose in ["DROP DATABASE of graph 7/1 databaseID ", "DROP DATABASE of graph 8/1 databaseID "] {
        assert!(asked.contains(whose), "whoever approves is not told whose database goes: {asked}");
    }
    // A name it gives itself is answered as one there is not.
    let asks = |name: &str| {
        let (tag, said) = connect(addr, "sec", None).run(None, &format!("SHOW PRIVILEGES ON GRAPH 7/1 DATABASE {name}"));
        assert_ne!(tag, SUCCESS, "{said:?}");
        said.get("message").cloned()
    };
    assert_eq!(asks("harbor"), asks("orchard"), "a name guessed at is confirmed");
    let said = asks("harbor");
    assert!(matches!(&said, Some(Value::Str(m)) if m.contains("has no database of this name")), "refused otherwise: {said:?}");
    told(addr, "sec", "SHOW PRIVILEGES ON GRAPH 7/1");

    // The realm's administrator is told its own, and whoever runs the server
    // beside it is told those and no others.
    assert!(told(addr, "tad", running).contains("harbor"));
    assert!(told(addr, "tad", "SHOW PRIVILEGES").contains("graph 7/1 database harbor"));
    assert!(!told(addr, "tad", running).contains("quarry"));
    let both = told(addr, "max", running);
    assert!(both.contains("harbor") && !both.contains("quarry"), "a server's administrator is told another realm's names: {both}");
    assert!(both.contains("a database of realm 8, namespace 1"), "{both}");

    // The id it is told is one it can stop by.
    let rows = connect(addr, "sam", None).all(None, "SHOW TRANSACTIONS YIELD transactionId, username WHERE username = 'bob' RETURN transactionId");
    let [Value::List(row)] = &rows[..] else {
        panic!("one transaction of bob's: {rows:?}");
    };
    let Some(Value::Str(id)) = row.first() else {
        panic!("an id is a string: {row:?}");
    };
    let stopped = told(addr, "sam", &format!("TERMINATE TRANSACTION '{id}'"));
    assert!(stopped.contains("Transaction terminated."), "{stopped}");

    // And nothing of either name is on the record.
    let deadline = Instant::now() + Duration::from_secs(10);
    let record = loop {
        let text = std::fs::read_to_string(d.0.join("export/audit.jsonl")).unwrap_or_default();
        if text.contains("TERMINATE TRANSACTION") || Instant::now() > deadline {
            break text;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(record.contains("CREATE DATABASE") && record.contains("TERMINATE TRANSACTION"), "the control: {record}");
    assert!(!record.contains("harbor") && !record.contains("quarry"), "the audit record holds a database's name");

    // Nor in the server's log, once each of the drops has been approved.
    let ids = connect(addr, "kate", None).all(None, "SHOW REQUESTS");
    for row in &ids {
        let Value::List(row) = row else { panic!("a row: {row:?}") };
        let Some(Value::Str(id)) = row.first() else { panic!("a request has an id: {row:?}") };
        connect(addr, "kate", None).all(None, &format!("APPROVE REQUEST '{id}'"));
    }
    engram_observe::log::set_sink(None);
    let said = lines.0.lock().unwrap_or_else(|e| e.into_inner()).join("\n");
    assert!(!said.is_empty(), "the control: the server says something in its log");
    assert!(!said.contains("harbor") && !said.contains("quarry"), "the server's log holds a database's name: {said}");
}
