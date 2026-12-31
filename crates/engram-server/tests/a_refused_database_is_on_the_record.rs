#![allow(clippy::disallowed_methods)]
//! A session refused a database is on the audit record: whose it is, of which
//! namespace, and by which road it asked. Never the name, and alike whether or
//! not there is one of it.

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
            "engram-srv-refused-{}-{}",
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

/// The trail as exported, once it holds `needle` or ten seconds are over.
fn exported(d: &Dir, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = std::fs::read_to_string(d.0.join("export/audit.jsonl")).unwrap_or_default();
        if text.contains(needle) || Instant::now() > deadline {
            return text;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_session_refused_a_database_is_on_the_record() {
    let d = Dir::new();
    let addr = serve(&d);
    for q in [
        "CREATE DATABASE quarry ON GRAPH 7/1",
        "CREATE ROLE clerks FOR REALM 7",
        "GRANT READ ON GRAPH 7/1 TO clerks",
        "GRANT ROLE clerks FOR REALM 7 TO USER 'alice'",
    ] {
        connect(addr, "tad", None).all(None, q);
    }
    let home = Some((7, 1));
    // `quarry` is there and not hers, `orchard` is nowhere.
    let begun = connect(addr, "alice", home).begin(Some("quarry"));
    assert_eq!(begun.1.get("code"), Some(&Value::Str("Neo.ClientError.Database.DatabaseNotFound".into())), "{:?}", begun.1);
    let ran = connect(addr, "alice", home).run(Some("orchard"), "RETURN 1 AS n");
    assert_eq!(ran.1.get("code"), Some(&Value::Str("Neo.ClientError.Database.DatabaseNotFound".into())), "{:?}", ran.1);
    let routed = connect(addr, "alice", home).ask(0x66, vec![map(&[]), Pack::Value(Value::List(Arc::default())), db(Some("quarry"))]);
    assert_eq!(routed.1.get("code"), Some(&Value::Str("Neo.ClientError.Database.DatabaseNotFound".into())), "{:?}", routed.1);

    for road in ["BEGIN", "RUN", "ROUTE"] {
        let class = format!("OPEN DATABASE BY {road}");
        let text = exported(&d, &class);
        let line = text.lines().find(|l| l.contains(&class));
        let line = line.unwrap_or_else(|| panic!("a session refused a database is not on the record, by {road}: {text}"));
        assert!(line.contains("\"7/1\""), "the record does not say of which namespace: {line}");
        assert!(line.contains("\"actor"), "the record does not say who asked: {line}");
    }
    let text = exported(&d, "OPEN DATABASE BY ROUTE");
    assert!(!text.contains("quarry") && !text.contains("orchard"), "the record of a refusal holds a database's name");

    // The control: once it is hers, each of the three is answered.
    connect(addr, "tad", None).all(None, "GRANT READ ON GRAPH 7/1 DATABASE quarry TO clerks");
    let quarry = Some("quarry");
    let answered = [
        connect(addr, "alice", home).begin(quarry),
        connect(addr, "alice", home).run(quarry, "RETURN 1 AS n"),
        connect(addr, "alice", home).ask(0x66, vec![map(&[]), Pack::Value(Value::List(Arc::default())), db(quarry)]),
    ];
    assert!(answered.iter().all(|(tag, _)| *tag == SUCCESS), "{answered:?}");
}
