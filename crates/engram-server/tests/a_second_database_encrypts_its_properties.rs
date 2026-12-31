#![allow(clippy::disallowed_methods)]
//! A property is encrypted in a namespace's second database as in its home:
//! by the statements with `DATABASE name` after the graph. What is encrypted
//! there is so there alone, nobody learns a name by one, and the keys go with
//! the database.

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
            "engram-srv-columns-{}-{}",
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
/// rest, with its key table and its store, where one principal is enough:
/// kate holds the keys, tad administers the realm, and alice and dan use it.
fn serve(d: &Dir) -> (SocketAddr, Arc<AtRest>, Store) {
    engram_bolt::server::serve_databases_for_test(true);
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
        ("tad", "[7]", "[\"tenant_admin:7\"]"),
        ("alice", "[7]", "[]"),
        ("dan", "[7]", "[]"),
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

const HOME: Option<(i64, i64)> = Some((7, 1));
const HARBOR: Option<&str> = Some("harbor");

/// The rows of `q`, run by `who` on the database `name` of namespace 1.
fn rows(addr: SocketAddr, who: &str, name: Option<&str>, q: &str) -> Vec<Vec<Value>> {
    let home = HOME.filter(|_| who == "alice" || who == "dan");
    let list = |v: Value| match v {
        Value::List(row) => row.to_vec(),
        other => panic!("a record holds a list, not {other:?}"),
    };
    connect(addr, who, home).all(name, q).into_iter().map(list).collect()
}

/// What `who` is refused `q` with, whole; an answer fails the test.
fn refused(addr: SocketAddr, who: &str, name: Option<&str>, q: &str, why: &str) -> String {
    let home = HOME.filter(|_| who == "alice" || who == "dan");
    let (tag, said) = connect(addr, who, home).run(name, q);
    assert_ne!(tag, SUCCESS, "{why}: {q}: {said:?}");
    format!("{said:?}")
}

/// Harbor and quarry in namespace 1, five people with a salary in harbor and
/// one at home, and who may read what: alice salaries in harbor, dan none.
fn set_up(addr: SocketAddr) {
    for q in [
        "CREATE DATABASE harbor ON GRAPH 7/1",
        "CREATE DATABASE quarry ON GRAPH 7/1",
        "CREATE ROLE staff FOR REALM 7",
        "CREATE ROLE payroll FOR REALM 7",
        "GRANT READ ON REALM 7 TO staff",
        "GRANT WRITE ON REALM 7 TO staff",
        "GRANT ROLE staff FOR REALM 7 TO USER 'alice'",
        "GRANT ROLE staff FOR REALM 7 TO USER 'dan'",
        "GRANT ROLE payroll FOR REALM 7 TO USER 'alice'",
    ] {
        rows(addr, "tad", None, q);
    }
    rows(addr, "alice", HARBOR, "UNWIND range(1, 5) AS i CREATE (:P {n: i, salary: 1000 + i})");
    rows(addr, "alice", None, "CREATE (:P {n: 1, salary: 7})");
    rows(addr, "tad", None, "CREATE COLUMN KEY hr ON GRAPH 7/1 DATABASE harbor");
    let done = rows(addr, "tad", None, "ALTER PROPERTY salary ON GRAPH 7/1 DATABASE harbor ENCRYPT WITH KEY hr");
    assert_eq!(done[0][3], Value::Int(5), "the values that were there are encrypted: {done:?}");
    rows(addr, "tad", None, "GRANT DECRYPT ON GRAPH 7/1 DATABASE harbor PROPERTIES salary TO payroll");
}

#[test]
fn a_property_is_encrypted_there_and_there_alone() {
    let d = Dir::new();
    let (addr, at_rest, store) = serve(&d);
    set_up(addr);
    let of_one = "MATCH (p:P {n: 1}) RETURN p.salary AS salary";
    assert_eq!(rows(addr, "alice", HARBOR, of_one), [[Value::Int(1001)]]);
    let beside = "MATCH (p:P {n: 1}) RETURN p.n AS n";
    assert_eq!(rows(addr, "dan", HARBOR, beside), [[Value::Int(1)]], "the control: he reads what is beside it");
    let said = refused(addr, "dan", HARBOR, of_one, "a property encrypted in a second database is read without DECRYPT");
    assert!(said.contains("holds no DECRYPT on"), "refused for another reason: {said}");
    // The home's is another property, and in the clear.
    assert_eq!(rows(addr, "dan", None, of_one), [[Value::Int(7)]]);

    let at = "SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1";
    assert!(rows(addr, "tad", None, at).is_empty(), "a home lists what another database encrypts");
    let listed = rows(addr, "tad", None, &format!("{at} DATABASE harbor"));
    assert_eq!((listed.len(), &listed[0][0], &listed[0][7]), (1, &s("7/1 database harbor"), &s("ACTIVE")), "{listed:?}");
    assert!(rows(addr, "tad", None, &format!("{at} DATABASE quarry")).is_empty());

    // A rotation, and what is written after it.
    rows(addr, "tad", None, "ROTATE COLUMN KEY hr ON GRAPH 7/1 DATABASE harbor");
    rows(addr, "alice", HARBOR, "CREATE (:P {n: 6, salary: 1006})");
    let all = rows(addr, "alice", HARBOR, "MATCH (p:P) RETURN sum(p.salary) AS total");
    assert_eq!(all, [[Value::Int(1001 + 1002 + 1003 + 1004 + 1005 + 1006)]]);

    // Dropped, it takes its column keys with it: the catalogue forgets a
    // graph's columns once every key of theirs is destroyed.
    let list = Databases::default();
    list.read(&store, None).expect("the list");
    let listed = list.find(Realm(7), Namespace(1), "harbor").expect("listed");
    let harbor = listed.number;
    let twice = refused(addr, "tad", None, "CREATE COLUMN KEY hr ON GRAPH 7/1 DATABASE harbor", "a key is made twice");
    assert!(!twice.contains(&harbor.0.to_string()), "a refusal gives a database's number: {twice}");
    assert!(twice.contains(&format!("7/1 DATABASE `{}`", listed.identity())), "a refusal does not say whose key it is: {twice}");
    rows(addr, "tad", None, "DROP DATABASE harbor ON GRAPH 7/1");
    assert!(at_rest.ring().is_namespace_dropped(Realm(7), harbor).expect("the key table"));
    let left = rows(addr, "tad", None, "SHOW ENCRYPTED PROPERTIES");
    assert!(left.is_empty(), "a dropped database leaves its encrypted properties: {left:?}");
}

/// One connection that goes to and fro between the home and a database is
/// held in each to what was granted there: below the graph, and to write.
#[test]
fn what_is_granted_in_one_database_holds_in_no_other() {
    let d = Dir::new();
    let (addr, _, _) = serve(&d);
    for q in [
        "CREATE DATABASE harbor ON GRAPH 7/1",
        "CREATE ROLE staff FOR REALM 7",
        "CREATE ROLE part FOR REALM 7",
        "GRANT READ ON REALM 7 TO staff",
        "GRANT WRITE ON REALM 7 TO staff",
        "GRANT ROLE staff FOR REALM 7 TO USER 'alice'",
        "GRANT READ ON GRAPH 7/1 TO part",
        "GRANT WRITE ON GRAPH 7/1 TO part",
        "GRANT READ ON GRAPH 7/1 DATABASE harbor NODES P TO part",
        "GRANT ROLE part FOR REALM 7 TO USER 'dan'",
    ] {
        rows(addr, "tad", None, q);
    }
    for name in [None, HARBOR] {
        rows(addr, "alice", name, "CREATE (:P {n: 1}) CREATE (:Q {n: 2})");
    }
    let mut dan = connect(addr, "dan", HOME);
    for _ in 0..2 {
        for (name, sees) in [(None, 2), (HARBOR, 1)] {
            assert_eq!(
                dan.all(name, "MATCH (n) RETURN count(n) AS n"),
                [Value::List(vec![Value::Int(sees)].into())],
                "a session is held to what another database grants it: {name:?}"
            );
        }
    }
    dan.all(None, "CREATE (:P {n: 3})");
    let said = refused(addr, "dan", HARBOR, "CREATE (:P {n: 3})", "a session writes in a database by a grant on its home");
    assert!(said.contains("Neo.ClientError.Security.Forbidden") && said.to_lowercase().contains("write"), "{said}");
    rows(addr, "tad", None, "GRANT WRITE ON GRAPH 7/1 DATABASE harbor TO part");
    connect(addr, "dan", HOME).all(HARBOR, "CREATE (:P {n: 3})");
}

#[test]
fn nobody_learns_of_a_database_by_a_column_statement() {
    let d = Dir::new();
    let (addr, _, store) = serve(&d);
    set_up(addr);
    let list = Databases::default();
    list.read(&store, None).expect("the list");
    let harbor = list.find(Realm(7), Namespace(1), "harbor").expect("listed");
    let (number, nothing) = (harbor.number.0, harbor.number.0 ^ 1);
    let on = |on: &str| {
        [
            format!("CREATE COLUMN KEY k {on}"),
            format!("ALTER PROPERTY salary {on} ENCRYPT WITH KEY hr"),
            format!("ALTER PROPERTY salary {on} AUDIT READS"),
            format!("SHOW ENCRYPTED PROPERTIES {on}"),
        ]
    };
    // Without the right: alike, whether or not there is one of the name.
    for (there, not) in on("ON GRAPH 7/1 DATABASE harbor").iter().zip(on("ON GRAPH 7/1 DATABASE orchard")) {
        let why = "a session without the right ran a column statement";
        let said = refused(addr, "dan", None, there, why);
        assert!(said.contains("Neo.ClientError.Security.Forbidden"), "{there}: refused for another reason: {said}");
        assert_eq!(
            said,
            refused(addr, "dan", None, &not, why),
            "a session without the right is told whether a name is taken"
        );
    }
    // By the hidden number: as one nothing is under.
    for (by, none) in on(&format!("ON GRAPH 7/{number}")).iter().zip(on(&format!("ON GRAPH 7/{nothing}"))).take(3) {
        let why = "a column statement reached a database by its number";
        let told = refused(addr, "tad", None, by, why).replace(&number.to_string(), "#");
        assert_eq!(told, refused(addr, "tad", None, &none, why).replace(&nothing.to_string(), "#"));
    }
    let by_number = format!("SHOW ENCRYPTED PROPERTIES ON GRAPH 7/{number}");
    assert!(rows(addr, "tad", None, &by_number).is_empty(), "a column statement reached a database by its number");

    // Whoever holds the keys is told no name, and works by the identity.
    let listed = format!("{:?}", rows(addr, "kate", None, "SHOW ENCRYPTED PROPERTIES"));
    let id = harbor.identity();
    assert!(!listed.contains("harbor") && listed.contains(&id), "a key administrator is told a database's name: {listed}");
    let rotates = |name: &str| format!("ROTATE COLUMN KEY hr ON GRAPH 7/1 DATABASE `{name}`");
    let why = "a name guessed at is confirmed to a key administrator";
    let said = refused(addr, "kate", None, &rotates("harbor"), why);
    assert!(said.contains("has no database of this name"), "refused for another reason: {said}");
    assert_eq!(said, refused(addr, "kate", None, &rotates("orchard"), why));
    rows(addr, "kate", None, &rotates(&id));

    // The control: whoever has the right is answered each, by the name.
    let named = "ON GRAPH 7/1 DATABASE harbor";
    for q in [
        format!("CREATE COLUMN KEY k {named}"),
        format!("ALTER PROPERTY note {named} ENCRYPT WITH KEY k"),
        format!("ALTER PROPERTY salary {named} AUDIT READS"),
        format!("SHOW ENCRYPTED PROPERTIES {named}"),
    ] {
        rows(addr, "tad", None, &q);
    }
}
