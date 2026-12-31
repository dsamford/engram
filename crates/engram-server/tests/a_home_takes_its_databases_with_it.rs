#![allow(clippy::disallowed_methods)]
//! `DROP NAMESPACE` of a home drops every database it has, and `DESTROY
//! KEYS` those of every home of the realm: their keys are gone and nobody
//! goes on in one by the time the statement answers, with no restart. And a
//! start that finds no database writes nothing.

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
use engram_server::databases::Databases;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::{AtRest, Store};
use engram_test_tls::{Stream, pki};

const SUCCESS: u8 = 0x70;
const FAILURE: u8 = 0x7F;

/// `answer` is refused because what it stood on, or named, is gone.
fn gone((tag, said): (u8, Meta), what: &str) {
    let ends = ["Neo.ClientError.Transaction.Terminated", "Neo.ClientError.Database.DatabaseNotFound"];
    let why = matches!(said.get("code"), Some(Value::Str(code)) if ends.contains(&code.as_str()));
    assert!(tag == FAILURE && why, "{what}: {said:?}");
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

    fn commit(&mut self) -> (u8, Meta) {
        self.ask(0x12, Vec::new())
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

    /// The one record of stream `qid`, whole.
    fn row(&mut self, qid: i64) -> Vec<Value> {
        self.send(0x3F, vec![map(&[("n", Value::Int(-1)), ("qid", Value::Int(qid))])]);
        let (tag, fields) = self.next();
        assert_eq!(tag, 0x71, "a record");
        let Some(Value::List(row)) = fields.into_iter().next().and_then(|f| f.into_value().ok()) else {
            panic!("a record holds a list");
        };
        assert_eq!(self.next().0, SUCCESS, "one record");
        row.to_vec()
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

// ─── A server that seals at rest ────────────────────────────────────────────

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-home-{}-{}",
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
/// rest, with its key table and its store: kate and omar are its key
/// administrators, tad the realm's, and alice a user of it.
fn serve(d: &Dir, dual_control: bool) -> (SocketAddr, Arc<AtRest>, Store) {
    engram_bolt::server::serve_databases_for_test(true);
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.0.join("conf/pw.phc"), format!("{phc}\n")).expect("write");
    let mut text = format!(
        "[auth]\nadmin_step_up = false\ndual_control = {dual_control}\n\n{}\n\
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
    (addr, at_rest, store)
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

/// Realm 7 with the databases harbor and quarry in namespace 2 and meadow in
/// namespace 1, a node in each, and alice, who reads and writes them all.
/// The numbers of the three, in that order.
fn three_databases(addr: SocketAddr, store: &Store) -> [Namespace; 3] {
    let mut tad = connect(addr, "tad", None);
    for q in [
        "CREATE DATABASE harbor ON GRAPH 7/2",
        "CREATE DATABASE quarry ON GRAPH 7/2",
        "CREATE DATABASE meadow ON GRAPH 7/1",
        "CREATE ROLE staff FOR REALM 7",
        "GRANT READ ON REALM 7 TO staff",
        "GRANT WRITE ON REALM 7 TO staff",
        "GRANT ROLE staff FOR REALM 7 TO USER 'alice'",
    ] {
        tad.all(None, q);
    }
    for (home, name) in [(2, "harbor"), (2, "quarry"), (1, "meadow")] {
        connect(addr, "alice", Some(home)).all(Some(name), "CREATE (:Crate)");
    }
    let list = Databases::default();
    list.read(store, None).expect("the list");
    [(2, "harbor"), (2, "quarry"), (1, "meadow")]
        .map(|(home, name)| list.find(Realm(7), Namespace(home), name).expect("listed").number)
}

/// How often the exported trail holds a database's drop, once it holds `n`.
fn drops_on_the_record(d: &Dir, n: usize) -> usize {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = std::fs::read_to_string(d.0.join("export/audit.jsonl")).unwrap_or_default();
        let drops = text.matches("\"op\":\"drop database\"").count();
        if drops >= n || Instant::now() > deadline {
            return drops;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn nobody_goes_on_in_a_database_whose_home_is_dropped() {
    let d = Dir::new();
    let (addr, at_rest, store) = serve(&d, false);
    let [harbor, quarry, meadow] = three_databases(addr, &store);
    let ring = at_rest.ring();
    let destroyed = |number| ring.is_namespace_dropped(Realm(7), number).expect("the key table");
    assert!(![harbor, quarry, meadow].into_iter().any(destroyed), "the control: their keys are live");

    // One stands in a transaction, one comes with a statement of its own.
    let mut standing = connect(addr, "alice", Some(2));
    assert_eq!(standing.begin(Some("harbor")).0, SUCCESS);
    standing.all(None, "CREATE (:Crate)");
    let mut between = connect(addr, "alice", Some(2));
    assert_eq!(between.crates(Some("quarry")), 1);

    connect(addr, "kate", None).all(None, "DROP NAMESPACE 2 FOR REALM 7");
    for number in [harbor, quarry] {
        assert!(destroyed(number), "a home was dropped and a database of it keeps its key");
    }
    assert!(!destroyed(meadow), "a home's drop took another home's database");
    gone(standing.commit(), "a transaction was committed in a database whose home is dropped");
    gone(between.run(Some("quarry"), "MATCH (c:Crate) RETURN c"), "a statement ran in a database whose home is dropped");
    assert_eq!(drops_on_the_record(&d, 2), 2, "a home's drop does not put each of its databases' on the record");
    assert_eq!(connect(addr, "alice", Some(1)).crates(Some("meadow")), 1, "the control: the other home goes on");

    let list = Databases::default();
    list.read(&store, None).expect("the list");
    for number in [harbor, quarry] {
        assert!(list.hides(Realm(7), number), "a dropped database's number is free");
    }
    assert!(list.of(Realm(7), Namespace(2)).is_empty(), "a dropped home still lists its databases");
}

/// The keys of a realm go by one act, and the list says so of every database
/// of it at once.
#[test]
fn a_shredded_realm_lists_no_database() {
    let d = Dir::new();
    let (addr, _, store) = serve(&d, false);
    three_databases(addr, &store);
    let mut standing = connect(addr, "alice", Some(1));
    assert_eq!(standing.begin(Some("meadow")).0, SUCCESS);
    assert_eq!(standing.commit().0, SUCCESS, "the control: before the shred it commits");
    assert_eq!(standing.begin(Some("meadow")).0, SUCCESS);
    connect(addr, "kate", None).all(None, "DESTROY KEYS FOR REALM 7");
    gone(standing.commit(), "a transaction was committed in a shredded realm's database");
    let list = Databases::default();
    list.read(&store, None).expect("the list");
    for home in [1, 2] {
        assert!(list.of(Realm(7), Namespace(home)).is_empty(), "a shredded realm still lists its databases");
    }
    assert_eq!(drops_on_the_record(&d, 3), 3, "a realm's shred does not put each of its databases' drop on the record");
}

/// Whoever approves is told how many databases go with a home, and none of
/// their names.
#[test]
fn whoever_approves_is_told_how_many_go_with_it() {
    let d = Dir::new();
    let (addr, at_rest, store) = serve(&d, true);
    let [harbor, quarry, meadow] = three_databases(addr, &store);
    connect(addr, "kate", None).all(None, "DROP NAMESPACE 2 FOR REALM 7");
    let mut omar = connect(addr, "omar", None);
    let (_, said) = omar.run(None, "SHOW REQUESTS");
    let Some(Value::Int(qid)) = said.get("qid") else {
        panic!("{said:?}");
    };
    let row = omar.row(*qid);
    let [Value::Str(id), Value::Str(what), ..] = &row[..] else {
        panic!("a request: {row:?}");
    };
    assert_eq!(what, "DROP NAMESPACE 2 FOR REALM 7, and 2 databases with it", "whoever approves is not told how many go");
    let told = format!("{row:?}");
    assert!(!told.contains("harbor") && !told.contains("quarry"), "a request names a home's databases: {told}");
    let id = id.clone();
    omar.all(None, &format!("APPROVE REQUEST '{id}'"));
    let ring = at_rest.ring();
    for (number, gone) in [(harbor, true), (quarry, true), (meadow, false)] {
        assert_eq!(
            ring.is_namespace_dropped(Realm(7), number).expect("the key table"),
            gone,
            "an approved drop of a home left a database of it, or took another's"
        );
    }
}
