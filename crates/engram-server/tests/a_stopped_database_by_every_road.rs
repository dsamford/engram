//! A STOPPED DATABASE BY EVERY ROAD: whoever is shown one by `SHOW DATABASES` and names it, by
//! whatever message, is told by its name that it is stopped; anybody else hears what they hear of
//! a name nobody gave, to the letter. The code is one for both, and no driver asks it again: the
//! words tell them apart. Once it is started it is answered again, in one life of the
//! server and in the next, and from a restored backup. A road is asked of the database online
//! first: one that is refused there with other words than an absent name's is no road, and has to
//! be refused in the same words while the database is stopped. Nothing ends at the first fault:
//! each road is printed with what its caller hears, and the faults are told together.
//!
//! WHICH LINE HOLDS WHICH ROAD (engram-server databases.rs, `Door`): BEGIN and RUN ask `find` and
//! then `open`, which asks `stands`, so either alone refuses them. ROUTE opens nothing: `find`
//! alone refuses it. A transaction begun before the STOP asks `stands` alone, at its next
//! statement and at its COMMIT.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::backup::{backup_with, restore_with};
use engram_server::config::SecurityConfig;
use engram_server::databases::Databases;
use engram_server::host::{Connection, Host, HostOptions};
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

const NOT_FOUND: &str = "Neo.ClientError.Database.DatabaseNotFound";
const TOLD: &str = "the database `harbor` is stopped: its administrator starts it with START DATABASE";
const SUCCESS: u8 = 0x70;
const HARBOR: Option<&str> = Some("harbor");
const COUNT: &str = "MATCH (c:Crate) RETURN count(c) AS n";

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
    /// A session on `sock`, of Bolt 5.8, logged on as `who`, of the namespace numbered `at`
    /// where one is named; or what it is refused with.
    fn try_open(sock: S, who: Option<&str>, at: Option<u32>) -> Result<Client<S>, (u8, Meta)> {
        let mut c = Client(sock);
        let mut hello = vec![0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x08, 0x05];
        hello.extend([0u8; 12]);
        c.0.write_all(&hello).expect("handshake");
        let mut version = [0u8; 4];
        c.0.read_exact(&mut version).expect("version");
        assert_eq!(version, [0, 0, 8, 5], "Bolt 5.8");
        let home: Vec<(&str, Value)> =
            at.map(|n| vec![("realm", Value::Int(1)), ("namespace", Value::Int(i64::from(n)))]).unwrap_or_default();
        let greeted = c.ask(0x01, vec![map(&home)]);
        if greeted.0 != SUCCESS {
            return Err(greeted);
        }
        let credential: Vec<(&str, Value)> = who
            .map(|who| vec![("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])
            .unwrap_or_default();
        let logged_on = c.ask(0x6A, vec![map(&credential)]);
        if logged_on.0 == SUCCESS { Ok(c) } else { Err(logged_on) }
    }

    fn open(sock: S, who: Option<&str>) -> Client<S> {
        Client::try_open(sock, who, None).unwrap_or_else(|e| panic!("{who:?} logs on: {e:?}"))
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

// ─── The roads ──────────────────────────────────────────────────────────────

/// What a caller hears: nothing amiss, or a refusal's code and words.
type Hears = Result<(), (String, String)>;

fn hears((tag, said): (u8, Meta)) -> Hears {
    if tag == SUCCESS {
        return Ok(());
    }
    let text = |k: &str| match said.get(k) {
        Some(Value::Str(v)) => v.to_string(),
        _ => String::new(),
    };
    // Bolt 5.7 and later name the code apart from the GQL status.
    let code = if said.contains_key("neo4j_code") { text("neo4j_code") } else { text("code") };
    Err((code, text("message")))
}

fn route(name: Option<&str>) -> Vec<Pack> {
    vec![map(&[]), Pack::Value(Value::List(Arc::default())), db(name)]
}

/// Each road to the database `name`, by a session of its own; `open` takes a namespace's number
/// for the one that names it so.
fn roads<S: Read + Write>(
    name: &str,
    number: u32,
    open: &mut dyn FnMut(Option<u32>) -> Result<Client<S>, (u8, Meta)>,
) -> Vec<(&'static str, Hears)> {
    let mut session = || open(None).unwrap_or_else(|e| panic!("the home is opened: {e:?}"));
    let mut heard = vec![
        ("BEGIN", hears(session().begin(Some(name)))),
        ("RUN, a read", hears(session().run(Some(name), COUNT))),
        ("RUN, in capitals", hears(session().run(Some(&name.to_uppercase()), COUNT))),
        ("ROUTE", hears(session().ask(0x66, route(Some(name))))),
        ("USE, first in the statement", hears(session().run(None, &format!("USE {name} {COUNT}")))),
        ("USE, in a subquery", hears(session().run(None, &format!("CALL {{ USE {name} {COUNT} }} RETURN n")))),
    ];
    heard.push(("HELLO and LOGON, by its number", open(Some(number)).map(drop).map_or_else(hears, Ok)));
    heard
}

/// What `who` hears on every road, of the database online, stopped and started again.
struct Heard {
    online: Vec<(&'static str, Hears)>,
    stopped: Vec<(&'static str, Hears)>,
    started: Vec<(&'static str, Hears)>,
    /// Whether `SHOW DATABASES` lists it to them.
    shown: bool,
}

/// Print each road and what is heard on it, and tell its fault, if it has one.
fn judge(who: &str, when: &str, heard: &Heard, faults: &mut Vec<String>) {
    for (((road, before), (_, now)), (_, after)) in heard.online.iter().zip(&heard.stopped).zip(&heard.started) {
        println!("{when} | {who} | {road} | stopped: {now:?}");
        // A road is one that opens it, or that names it and is refused for want of the right. Its
        // number is no name of it.
        let names_it =
            !road.starts_with("HELLO") && before.as_ref().map_or_else(|(code, _)| code == NOT_FOUND, |()| true);
        let told = matches!(now, Err((code, words)) if code == NOT_FOUND && words == TOLD);
        if heard.shown && names_it && !told {
            faults.push(format!(
                "who is shown a stopped database is not told that it is: {when}, {who}, by {road}: {now:?}"
            ));
        }
        if !heard.shown && now != before {
            faults.push(format!(
                "who is not shown a database is told that it is stopped: {when}, {who}, by {road}: {now:?}"
            ));
        }
        if !names_it && now != before {
            faults.push(format!(
                "a road that is none tells the states apart: {when}, {who}, by {road}: {before:?}, {now:?}"
            ));
        }
        if after != before {
            faults.push(format!("a database started again is not as it was: {when}, {who}, by {road}: {after:?}"));
        }
    }
}

fn number_of(store: &Store) -> u32 {
    let list = Databases::default();
    list.read(store, None).expect("the list");
    list.find(Realm(1), Namespace(1), "harbor").expect("listed").number.0
}

fn status(c: &mut Client<impl Read + Write>) -> Vec<Value> {
    c.all(None, "SHOW DATABASES YIELD name, currentStatus WHERE name = 'harbor' RETURN currentStatus")
}

struct Dir(PathBuf);

impl Dir {
    fn new(what: &str) -> Dir {
        let root = std::env::temp_dir().join(format!("engram-stopped-by-every-road-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "data"] {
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

/// A server of realm 1: tad administers it, and reads and writes all of it, as alice does; tess
/// administers it and reads the home alone; rita reads the home and no database.
fn serve(d: &Dir, store: Store) -> SocketAddr {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.0.join("conf/pw.phc"), format!("{phc}\n")).expect("write");
    let mut text = format!(
        "[auth]\nadmin_step_up = false\n\n{}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n\n\
         [[auth.role]]\nname = \"home\"\n\
         [[auth.grant]]\nrole = \"home\"\naction = \"read\"\nresource = \"namespace:1/1\"\n\
         [[auth.role]]\nname = \"all\"\n\
         [[auth.grant]]\nrole = \"all\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"all\"\naction = \"write\"\nresource = \"realm:1\"\n",
        pki().tls_section(),
        lit(&d.0.join("conf/keystore")),
        lit(&d.0.join("conf/unlock")),
        lit(&d.0.join("audit")),
        lit(&d.0.join("beacons/beacons")),
    );
    for (who, roles) in [
        ("tad", "[\"tenant_admin:1\", \"all\"]"),
        ("alice", "[\"all\"]"),
        ("tess", "[\"tenant_admin:1\", \"home\"]"),
        ("rita", "[\"home\"]"),
    ] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = 'file:{}'\nrealms = [1]\nroles = {roles}\n",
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
        let _ = run_server_with_config(listener, move || (store, Realm(1), Namespace(1)), cfg);
    });
    addr
}

fn over_tls(addr: SocketAddr) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(30);
    let sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(sock) => break sock,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    sock
}

#[test]
fn whoever_names_a_stopped_database_is_refused_by_every_road() {
    engram_bolt::server::serve_databases_for_test(true);
    let d = Dir::new("tls");
    let store = Store::new();
    let addr = serve(&d, store.clone());
    let mut tad = Client::open(over_tls(addr), Some("tad"));
    tad.all(None, "CREATE DATABASE harbor");
    tad.all(HARBOR, "UNWIND range(1, 100) AS i CREATE (:Crate {n: i})");
    let number = number_of(&store);
    let mut faults = Vec::new();
    let everybody = ["tad", "alice", "tess", "rita"];
    let of = |name: &str, who: &str| roads(name, number, &mut |at| Client::try_open(over_tls(addr), Some(who), at));
    let ask = |who: &str| of("harbor", who);
    let online = everybody.map(ask);
    for (administrator, reader) in online[0].iter().zip(&online[1]).take(4) {
        assert!(
            administrator.1.is_ok() && reader.1.is_ok(),
            "the control: online it is opened: {administrator:?}"
        );
    }
    assert!(online[0].len() >= 4 && online[1].len() >= 4, "the control: fewer roads than are asked");

    tad.all(None, "STOP DATABASE harbor");
    assert_eq!(status(&mut tad), [s("offline")], "whoever administers a stopped database is not shown that it is");
    let shown = everybody.map(|who| !status(&mut Client::open(over_tls(addr), Some(who))).is_empty());
    assert_eq!(shown, [true, true, true, false], "SHOW DATABASES lists it to others: {everybody:?}");

    let stopped = everybody.map(ask);
    // One that is not there, by the same roads, while the other is stopped.
    for (who, refused) in [("rita", &stopped[3]), ("alice", &of("orchard", "rita"))] {
        for ((road, absent), (_, hidden)) in of("orchard", who).iter().zip(refused).take(4) {
            assert!(matches!(absent, Err((code, _)) if code == NOT_FOUND), "{who}, by {road}: {absent:?}");
            assert_eq!(hidden, absent, "a stopped database and one there is not are told apart, by {road}");
        }
    }
    for q in ["CREATE ALIAS port FOR DATABASE harbor", "CREATE COMPOSITE DATABASE both"] {
        let told = hears(tad.run(None, q));
        println!("a way round | tad | {q} | {told:?}");
        if told.is_ok() {
            faults.push(format!("this build takes `{q}`: a road this test does not ask"));
        }
        assert_eq!(tad.ask(0x0F, Vec::new()).0, SUCCESS, "RESET");
    }
    tad.all(None, "START DATABASE harbor");
    let started = everybody.map(ask);
    let heard = online.into_iter().zip(stopped).zip(started).zip(shown);
    for (who, (((online, stopped), started), shown)) in everybody.into_iter().zip(heard) {
        let heard = Heard { online, stopped, started, shown };
        judge(who, "in one life", &heard, &mut faults);
    }
    assert_eq!(tad.crates(HARBOR), 100, "it does not hold what it held");
    assert!(faults.is_empty(), "{} fault(s):\n{}", faults.len(), faults.join("\n"));
}

/// Its next statement and its COMMIT are refused, whoever began it told that the database is
/// stopped, and nothing it wrote is there once it is started.
#[test]
fn a_transaction_begun_before_the_stop_ends_with_it() {
    engram_bolt::server::serve_databases_for_test(true);
    let d = Dir::new("begun");
    let addr = serve(&d, Store::new());
    let mut tad = Client::open(over_tls(addr), Some("tad"));
    tad.all(None, "CREATE DATABASE harbor");
    tad.all(HARBOR, "CREATE (:Crate)");
    let begun = |who: &str| {
        let mut c = Client::open(over_tls(addr), Some(who));
        assert_eq!(c.begin(HARBOR).0, SUCCESS);
        c.all(None, "CREATE (:Crate {n: 0})");
        c
    };
    let on = |c: &mut Client<Stream>, what: &str| {
        let told = hears(match what {
            "COMMIT" => c.commit(),
            _ => c.run(None, COUNT),
        });
        // It is over: the session goes on in its home.
        assert_eq!(c.ask(0x0F, Vec::new()).0, SUCCESS, "RESET");
        assert_eq!(c.crates(None), 0, "after {what}");
        told
    };
    let refused = |code: &str, words: &str| Err((code.to_string(), words.to_string()));
    let whats = ["COMMIT", "RUN"];

    let mut open = whats.map(|_| begun("alice"));
    tad.all(None, "STOP DATABASE harbor");
    let words = "the transaction's database `harbor` is stopped: nothing the transaction wrote took effect";
    for (c, what) in open.iter_mut().zip(whats) {
        assert_eq!(on(c, what), refused(NOT_FOUND, words), "a transaction begun before the STOP goes on, by {what}");
    }
    tad.all(None, "START DATABASE harbor");
    assert_eq!(tad.crates(HARBOR), 1, "a transaction begun before the STOP left what it wrote");
}

/// An embedding over the log in `dir`, or why it does not start; `at` is the namespace it serves
/// where none is named.
fn embedded(dir: &Path, at: u32) -> Result<Host, String> {
    let wal = dir.join("engram.wal");
    let store = move || (Store::open_wal_with(&wal, None).expect("the store opens"), Realm(1), Namespace(at));
    Host::start(store, ServerConfig::default(), HostOptions::default()).map_err(|e| e.to_string())
}

fn in_process(host: &Host, at: Option<u32>) -> Result<Client<InProcess>, (u8, Meta)> {
    let c = host.connect().expect("an in-process connection");
    Client::try_open(InProcess { c, replies: Vec::new() }, None, at)
}

/// The next start finds it as it was left, and so does a start over a restored backup. A server
/// that is given it for its default namespace, by its number, does not start, whatever its state.
#[test]
fn it_is_stopped_after_a_start_and_in_a_restored_backup() {
    engram_bolt::server::serve_databases_for_test(true);
    let d = Dir::new("restart");
    let (data, backup, target) = (d.0.join("data"), d.0.join("backup.wal"), d.0.join("target"));
    let ends = |host: Host| {
        let report = host.shutdown(Duration::from_secs(20));
        assert!(report.still_running.is_empty(), "{report:?}");
    };
    let read = |dir: &Path| number_of(&Store::open_wal_with(&dir.join("engram.wal"), None).expect("the store opens"));

    let host = embedded(&data, 1).expect("the first start");
    let mut c = in_process(&host, None).expect("a session");
    c.all(None, "CREATE DATABASE harbor");
    c.all(HARBOR, "CREATE (:Crate)");
    drop(c);
    ends(host);
    let number = read(&data);
    let by_default = |state: &str| match embedded(&data, number) {
        Ok(host) => {
            ends(host);
            panic!("a server started on a database by its number, {state}");
        }
        Err(e) => {
            println!("the default namespace is the database's number | {state} | {e}");
            assert!(e.contains("cannot be served"), "it did not start for another reason, {state}: {e}");
        }
    };
    by_default("online");
    let host = embedded(&data, 1).expect("the second start");
    let ask = |host: &Host| roads("harbor", number, &mut |at| in_process(host, at));
    let online = ask(&host);
    in_process(&host, None).expect("a session").all(None, "STOP DATABASE harbor");
    ends(host);
    by_default("stopped");
    backup_with(&data, &backup, None).expect("a backup of a store with a stopped database");
    restore_with(&backup, &target, None, None).expect("a restore");

    let mut faults = Vec::new();
    for (when, dir) in [("after a start", &data), ("from a restored backup", &target)] {
        assert_eq!(read(dir), number, "{when}: another number");
        let host = embedded(dir, 1).unwrap_or_else(|e| panic!("{when}: {e}"));
        let mut c = in_process(&host, None).expect("a session");
        println!("SHOW DATABASES | {when} | {:?}", status(&mut c));
        assert_eq!(status(&mut c), [s("offline")], "{when}: it is not shown as it was left");
        let stopped = ask(&host);
        c.all(None, "START DATABASE harbor");
        let heard = Heard { online: online.clone(), stopped, started: ask(&host), shown: true };
        judge("nobody logs on", when, &heard, &mut faults);
        assert_eq!(c.crates(HARBOR), 1, "{when}: it does not hold what it held");
        drop(c);
        ends(host);
    }
    assert!(faults.is_empty(), "{} fault(s):\n{}", faults.len(), faults.join("\n"));
}
