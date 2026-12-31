#![allow(clippy::disallowed_methods)]
//! A build that serves no databases yet, over a store that holds some: a
//! later build made them, or a backup of one was restored. Nobody finds one,
//! by any road and whatever their rights, and none is lost: their rows and
//! keys stay, the home goes on, a home that is dropped takes its own along,
//! and the start says how many there are and no name.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use engram_authz::AUTHZ_NS;
use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_server::backup::{backup_with, restore_with};
use engram_server::config::SecurityConfig;
use engram_server::databases::{Databases, NewDatabase};
use engram_server::host::{Connection, Host, HostOptions};
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::{AtRest, NamespaceRegistry, NamespaceRole, Store};
use engram_test_tls::{Stream, pki};

const SUCCESS: u8 = 0x70;
const NOT_FOUND: &str = "Neo.ClientError.Database.DatabaseNotFound";

/// The databases `names` of `home` in `store`, a node in each: their numbers.
fn make(store: &Store, (realm, home): (Realm, Namespace), names: &[&str]) -> Vec<Namespace> {
    let mut registry = NamespaceRegistry::new();
    registry.declare(AUTHZ_NS, NamespaceRole::System).expect("declare");
    let cap = registry.mint_system_write().expect("the one capability");
    let list = Databases::default();
    let mut fill = 2u8;
    let mut one = |name: &&str| {
        fill += 2;
        let new = NewDatabase { realm, home, name, now_ms: 1_000 };
        let made = list.make(store, &registry, &cap, new, &mut |b| {
            b.fill(fill);
            Ok(())
        });
        let number = made.unwrap_or_else(|e| panic!("{name}: {e:?}")).number;
        Graph::new(store.clone(), realm, number)
            .create_node(&["Crate".to_string()], &BTreeMap::new())
            .expect("a node");
        number
    };
    names.iter().map(&mut one).collect()
}

/// What the servers of this process say in their logs.
#[derive(Default)]
struct Lines(Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _: engram_observe::log::Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// This process a build that serves no databases, and its log heard.
fn without_databases() -> &'static Arc<Lines> {
    static LINES: OnceLock<Arc<Lines>> = OnceLock::new();
    LINES.get_or_init(|| {
        engram_bolt::server::serve_databases_for_test(false);
        let lines = Arc::new(Lines::default());
        engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
        lines
    })
}

/// The start's one line of a store that holds `n` databases, and no name in
/// anything that was said.
fn said_at_the_start(lines: &Lines, n: usize) {
    let lines = lines.0.lock().unwrap_or_else(|e| e.into_inner());
    let of = format!("the store holds {n} database(s) beside its namespaces' homes, and this build serves none of them");
    assert_eq!(lines.iter().filter(|l| l.contains(&of)).count(), 1, "a start does not say once what it does not serve: {lines:?}");
    for name in ["harbor", "quarry", "meadow"] {
        assert!(!lines.iter().any(|l| l.contains(name)), "the log holds a database's name: {lines:?}");
    }
}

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
    /// the namespace `home`.
    fn open(sock: S, who: Option<&str>, home: Option<i64>) -> Client<S> {
        let mut c = Client(sock);
        let mut hello = vec![0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x08, 0x05];
        hello.extend([0u8; 12]);
        c.0.write_all(&hello).expect("handshake");
        let mut version = [0u8; 4];
        c.0.read_exact(&mut version).expect("version");
        assert_eq!(version, [0, 0, 8, 5], "Bolt 5.8");
        let home: Vec<(&str, Value)> = home.map(|ns| vec![("realm", Value::Int(7)), ("namespace", Value::Int(ns))]).unwrap_or_default();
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

    /// The records of stream `qid`, each its first field, and what ended it.
    fn pull(&mut self, qid: i64) -> (Vec<Value>, Meta) {
        self.send(0x3F, vec![map(&[("n", Value::Int(-1)), ("qid", Value::Int(qid))])]);
        let mut rows = Vec::new();
        loop {
            let (tag, fields) = self.next();
            let first = fields.into_iter().next().and_then(|f| f.into_value().ok());
            match (tag, first) {
                (0x71, Some(Value::List(row))) => rows.push(row[0].clone()),
                (SUCCESS, Some(Value::Map(m))) => return (rows, m),
                other => panic!("a PULL is answered with {other:?}"),
            }
        }
    }

    /// `q` on `name`, run and read whole: its first column.
    fn all(&mut self, name: Option<&str>, q: &str) -> Vec<Value> {
        let (tag, said) = self.run(name, q);
        assert_eq!(tag, SUCCESS, "{q} on {name:?}: {said:?}");
        let Some(Value::Int(qid)) = said.get("qid") else {
            panic!("a RUN names its stream: {said:?}");
        };
        self.pull(*qid).0
    }

    /// How many crates there are on `name`.
    fn crates(&mut self, name: Option<&str>) -> i64 {
        match self.all(name, "MATCH (c:Crate) RETURN count(c) AS n")[..] {
            [Value::Int(n)] => n,
            ref other => panic!("a count is one number, not {other:?}"),
        }
    }
}

/// The client half of an in-process session, as a stream.
struct InProcess {
    c: Connection,
    replies: Vec<u8>,
}

impl Read for InProcess {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.replies.is_empty() {
            self.replies = self.c.recv_timeout(Duration::from_secs(30)).map_err(std::io::Error::other)?;
        }
        let n = out.len().min(self.replies.len());
        out[..n].copy_from_slice(&self.replies[..n]);
        self.replies.drain(..n);
        Ok(n)
    }
}

impl Write for InProcess {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.c.send(bytes.to_vec()).map_err(std::io::Error::other)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// ─── A server that seals at rest ────────────────────────────────────────────

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-kept-{}-{}",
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

/// A server of realm 7's namespaces 1 and 2 over a directory, sealing at
/// rest, with its key table and its store, which holds two databases of
/// namespace 2: their numbers. kate and omar are its key administrators, tad
/// and tess the realm's, and alice a user of it.
fn serve(d: &Dir) -> (SocketAddr, Arc<AtRest>, Store, Vec<Namespace>) {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.0.join("conf/pw.phc"), format!("{phc}\n")).expect("write");
    let mut text = format!(
        "[auth]\nadmin_step_up = false\ndual_control = false\n\n{}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [[namespace]]\nrealm = 7\nnamespace = 2\n",
        pki().tls_section(),
        lit(&d.0.join("conf/keystore")),
        lit(&d.0.join("conf/unlock")),
        lit(&d.0.join("audit")),
        lit(&d.0.join("beacons/beacons")),
        lit(&d.0.join("export/audit.jsonl")),
    );
    for (who, realms, roles) in [
        ("kate", "[]", "[\"key_admin\"]"),
        ("omar", "[]", "[\"key_admin\"]"),
        ("tad", "[7]", "[\"tenant_admin:7\"]"),
        ("tess", "[7]", "[\"tenant_admin:7\"]"),
        ("alice", "[7]", "[]"),
    ] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = 'file:{}'\nrealms = {realms}\nroles = {roles}\n",
            d.0.join("conf/pw.phc").display()
        ));
    }
    let security = SecurityConfig::parse(&text).expect("the configuration parses");
    let ring = engram_server::audit::open_ring(security.keys.as_ref().expect("keys"), None).expect("ring");
    let at_rest = AtRest::new(ring, Arc::new(engram_server::unix_ms));
    let data = d.0.join("data");
    let (store, cache) =
        Store::open_paged_dir_with_wal_with(&data, 4 << 20, &data.join("engram.wal"), Some(Arc::clone(&at_rest)))
            .expect("open paged");
    // Another build made them, before this one opens the store.
    at_rest.ring().provision(Realm(7), engram_server::unix_ms()).expect("the realm's key");
    let numbers = make(&store, (Realm(7), Namespace(2)), &["harbor", "quarry"]);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(security)),
        read_timeout: Some(Duration::from_secs(30)),
        paged_dir: Some(data),
        paged_spill_cache: Some(cache),
        ..ServerConfig::default()
    };
    let served = store.clone();
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (served, Realm(7), Namespace(1)), cfg);
    });
    (addr, at_rest, store, numbers)
}

fn connect(addr: SocketAddr, who: &str, home: Option<i64>) -> Client<Stream> {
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

/// How each road answers one who names `name`: BEGIN, RUN and ROUTE.
fn by_each_road<S: Read + Write>(mut open: impl FnMut() -> Client<S>, name: &str) -> Vec<(u8, Meta)> {
    let route = |c: &mut Client<S>| c.ask(0x66, vec![map(&[]), Pack::Value(Value::List(Arc::default())), db(Some(name))]);
    vec![
        open().begin(Some(name)),
        open().run(Some(name), "MATCH (c:Crate) RETURN count(c) AS n"),
        route(&mut open()),
    ]
}

fn code(answer: &(u8, Meta)) -> Option<&str> {
    match answer.1.get("code") {
        Some(Value::Str(code)) => Some(code),
        _ => None,
    }
}

/// Not found on any road, and told as one there never was.
fn found_by_nobody<S: Read + Write>(who: &str, mut open: impl FnMut() -> Client<S>) {
    let never = by_each_road(&mut open, "orchard");
    for name in ["harbor", "quarry"] {
        let told = by_each_road(&mut open, name);
        for answer in &told {
            assert_eq!(code(answer), Some(NOT_FOUND), "a database this build does not serve was found by {who}: {answer:?}");
        }
        assert_eq!(told, never, "{who} is told that a database is there");
    }
}

// ─── What is asked ──────────────────────────────────────────────────────────

#[test]
fn nobody_finds_one_and_its_home_takes_it_along() {
    let lines = without_databases();
    let d = Dir::new();
    let (addr, at_rest, store, numbers) = serve(&d);
    let mut tad = connect(addr, "tad", None);
    for q in [
        "CREATE ROLE staff FOR REALM 7",
        "GRANT READ ON REALM 7 TO staff",
        "GRANT WRITE ON REALM 7 TO staff",
        "GRANT ROLE staff FOR REALM 7 TO USER 'alice'",
    ] {
        tad.all(None, q);
    }
    // Nobody gives a role to themselves.
    connect(addr, "tess", None).all(None, "GRANT ROLE staff FOR REALM 7 TO USER 'tad'");
    said_at_the_start(lines, 2);
    connect(addr, "alice", Some(2)).all(None, "CREATE (:Crate)");

    // Alice may read and write whatever the realm has, and tad administers it.
    for who in ["alice", "tad"] {
        found_by_nobody(who, || connect(addr, who, Some(2)));
    }
    let list = Databases::default();
    list.read(&store, None).expect("the list");
    let harbor = list.find(Realm(7), Namespace(2), "harbor").expect("the control: the store holds it").identity();
    for of in ["GRANT READ ON GRAPH 7/2 DATABASE # TO staff", "SHOW ENCRYPTED PROPERTIES ON GRAPH 7/2 DATABASE #"] {
        let told = |name: &str| connect(addr, "tad", None).run(None, &of.replace('#', name));
        let never = told("orchard");
        assert_eq!(code(&never), Some(NOT_FOUND), "{of}");
        // The control: of the home itself it is answered.
        let home = of.replace(" DATABASE #", "");
        let (tag, said) = connect(addr, "tad", None).run(None, &home);
        assert_eq!(tag, SUCCESS, "{home}: {said:?}");
        for name in ["harbor".to_string(), format!("`{harbor}`")] {
            assert_eq!(told(&name), never, "a database this build does not serve was found by a statement: {of}");
        }
    }
    let answer = connect(addr, "tad", None).run(None, "DROP DATABASE harbor ON GRAPH 7/2");
    assert_eq!(code(&answer), Some("Neo.ClientError.Statement.NotSupported"), "{answer:?}");

    // None of it is gone for that, and the home is as it was.
    let ring = at_rest.ring();
    let destroyed = |number| ring.is_namespace_dropped(Realm(7), number).expect("the key table");
    for number in &numbers {
        assert!(store.may_hold_namespace(Realm(7), *number), "a database nobody finds has lost its rows");
        assert!(!destroyed(*number), "a database nobody finds has lost its key");
    }
    assert_eq!(connect(addr, "alice", Some(2)).crates(None), 1, "the home is not as it was");

    connect(addr, "kate", None).all(None, "DROP NAMESPACE 2 FOR REALM 7");
    for number in numbers {
        assert!(destroyed(number), "a home was dropped and left a database nobody finds with its key");
    }
}

/// A backup of a build that serves them, restored and opened by one that does
/// not.
#[test]
fn a_restored_backup_keeps_what_this_build_does_not_serve() {
    let lines = without_databases();
    let d = Dir::new();
    let text = format!(
        "{}\n[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n",
        pki().unauthenticated_config(),
        lit(&d.0.join("conf/live.keystore")),
        lit(&d.0.join("conf/live.unlock")),
    );
    let sec = SecurityConfig::parse(&text).expect("the configuration parses");
    let keys = sec.keys.clone().expect("[keys]");
    let opened = |dir: &Path| {
        let at_rest = engram_server::at_rest::prepare(&sec, dir).expect("the directory boots").at_rest;
        Store::open_wal_with(&dir.join("engram.wal"), at_rest).expect("open")
    };
    let crates = |store: &Store, number: Namespace| {
        let stmt = engram_cypher::parse_any("MATCH (c:Crate) RETURN count(c) AS n").expect("a query");
        let graph = Graph::new(store.clone(), Realm(1), number);
        engram_graph::run_stmt(&graph, &stmt, BTreeMap::new()).expect("a count").rows
    };
    let one = vec![vec![Value::Int(1)]];
    let (data, backup, target) = (d.0.join("data"), d.0.join("backup.wal"), d.0.join("target"));
    let numbers = {
        let store = opened(&data);
        Graph::new(store.clone(), Realm(1), Namespace(1))
            .create_node(&["Crate".to_string()], &BTreeMap::new())
            .expect("a node");
        make(&store, (Realm(1), Namespace(1)), &["harbor", "quarry", "meadow"])
    };
    backup_with(&data, &backup, Some(&keys)).expect("a backup");
    restore_with(&backup, &target, None, Some(&keys)).expect("a restore");

    let store = opened(&target);
    let cfg = ServerConfig {
        security: Some(Arc::new(sec.clone())),
        ..ServerConfig::default()
    };
    let host = Host::start(move || (store, Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("the restored store is opened");
    said_at_the_start(lines, 3);
    let open = || {
        let c = host.connect().expect("an in-process connection");
        Client::open(InProcess { c, replies: Vec::new() }, None, None)
    };
    assert_eq!(open().crates(None), 1, "the home of a restored store is not served");
    found_by_nobody("whoever opens a session", open);
    let answer = open().run(None, "SHOW DATABASES");
    assert_eq!(code(&answer), Some("Neo.ClientError.Statement.NotSupported"), "{answer:?}");
    let report = host.shutdown(Duration::from_secs(10));
    assert!(report.still_running.is_empty(), "{report:?}");
    drop(host);

    let store = opened(&target);
    for number in numbers {
        assert_eq!(crates(&store, number), one, "a database this build does not serve lost its rows");
    }
    assert_eq!(crates(&store, Namespace(1)), one);
}
