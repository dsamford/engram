#![allow(clippy::disallowed_methods)]
//! A second database of a namespace is under a number of its realm, and no
//! number a client names reaches it: not in `HELLO`, not in `LOGON`, not in
//! `USE NAMESPACE`, nor in one inside `engram.snapshot.run`,
//! with authentication on, with it off, and in an embedding with no security
//! configuration, where any other number opens a graph. It is refused as a
//! number nothing is under, in the same words, even where the configuration
//! declares it as a namespace.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use engram_authz::AUTHZ_NS;
use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::databases::{Databases, FIRST_NUMBER, NewDatabase};
use engram_server::host::{Connection, Host, HostOptions};
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::{NamespaceRegistry, NamespaceRole, Store};
use engram_test_tls::{Stream, pki};

/// The number the test's database is given.
const NUMBER: u32 = FIRST_NUMBER + 5;

/// A number nothing is under, for what a client is told of one.
const NOTHING: u32 = FIRST_NUMBER + 6;

/// Another namespace of the realm, which a client may read by its number.
const BESIDE: u32 = 2;

/// A store whose list holds the database `harbor` of namespace 1 of realm 1
/// under [`NUMBER`], with one node of its own.
fn store_with_a_second_database() -> Store {
    let store = Store::new();
    let mut registry = NamespaceRegistry::new();
    registry.declare(AUTHZ_NS, NamespaceRole::System).expect("declare");
    let cap = registry.mint_system_write().expect("the one capability");
    let new = NewDatabase {
        realm: Realm(1),
        home: Namespace(1),
        name: "harbor",
        now_ms: 1_000,
    };
    // The number is drawn from four bytes, and the identity from sixteen.
    let made = Databases::default()
        .make(&store, &registry, &cap, new, &mut |b| {
            b.fill(0);
            if let [_, _, _, last] = b {
                *last = 5;
            }
            Ok(())
        })
        .expect("a second database");
    assert_eq!(made.number, Namespace(NUMBER), "the control: the number drawn");
    Graph::new(store.clone(), Realm(1), Namespace(NUMBER))
        .create_node(&["Hidden".to_string()], &std::collections::BTreeMap::new())
        .expect("a node of it");
    store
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
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

/// The next message: its tag, and its first field.
fn read(sock: &mut impl Read) -> (u8, Option<Value>) {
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
            return (tag, fields.into_iter().next().and_then(|f| f.into_value().ok()));
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// A failure's code and message, or `None` for anything else.
fn refusal((tag, first): (u8, Option<Value>)) -> Option<(String, String)> {
    let (0x7F, Some(Value::Map(m))) = (tag, first) else {
        return None;
    };
    let text = |k: &str| match m.get(k) {
        Some(Value::Str(v)) => v.to_string(),
        _ => String::new(),
    };
    Some((text("code"), text("message")))
}

/// A session on `sock`, its `HELLO` naming namespace `ns` and its `LOGON`
/// `who`, or what it was refused with.
fn session<S: Read + Write>(mut sock: S, ns: Option<u32>, who: Option<&str>) -> Result<S, (String, String)> {
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut version = [0u8; 4];
    sock.read_exact(&mut version).expect("version");
    let extras: Vec<(&str, Value)> = ns.map(|n| ("namespace", Value::Int(i64::from(n)))).into_iter().collect();
    sock.write_all(&msg(0x01, vec![map(&extras)])).expect("hello");
    if let Some(refused) = refusal(read(&mut sock)) {
        return Err(refused);
    }
    let credential: Vec<(&str, Value)> = who
        .map(|who| vec![("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])
        .unwrap_or_default();
    sock.write_all(&msg(0x6A, vec![map(&credential)])).expect("logon");
    match refusal(read(&mut sock)) {
        Some(refused) => Err(refused),
        None => Ok(sock),
    }
}

/// `q`'s one value, or what it was refused with.
fn ask<S: Read + Write>(sock: &mut S, q: &str) -> Result<Value, (String, String)> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    if let Some(refused) = refusal(read(sock)) {
        return Err(refused);
    }
    let (tag, row) = read(sock);
    assert_eq!(tag, 0x71, "{q}: a record");
    let Some(Value::List(row)) = row else {
        panic!("{q}: a record holds a list");
    };
    assert_eq!(read(sock).0, 0x70, "{q}: the end of the records");
    Ok(row[0].clone())
}

/// A bookmark of `sock`'s session, for a statement that reads a past point.
fn bookmark<S: Read + Write>(sock: &mut S) -> String {
    let mut b = msg(0x10, vec![Pack::Value(s("RETURN 1 AS n")), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let mut last = None;
    for _ in 0..3 {
        last = read(sock).1;
    }
    match last {
        Some(Value::Map(m)) => match m.get("bookmark") {
            Some(Value::Str(b)) => b.to_string(),
            other => panic!("a bookmark is a string, not {other:?}"),
        },
        other => panic!("the end of the records is a map, not {other:?}"),
    }
}

/// What a client is told, with the number it named taken out.
fn told<T>(answer: Result<T, (String, String)>, number: u32) -> Option<(String, String)> {
    answer.err().map(|(code, message)| (code, message.replace(&number.to_string(), "#")))
}

/// The three questions, in the server `connect` reaches: a session naming the
/// database's number, a statement naming it, and what the home holds.
fn no_number_reaches_it<S: Read + Write>(mode: &str, who: Option<&str>, reads_namespaces: bool, connect: impl Fn() -> S) {
    let by_number = told(session(connect(), Some(NUMBER), who), NUMBER);
    let (code, _) = by_number.clone().unwrap_or_else(|| panic!("a session was opened on a database by its number ({mode})"));
    assert_eq!(code, "Neo.ClientError.Database.DatabaseNotFound", "{mode}");

    let mut home = session(connect(), None, who).unwrap_or_else(|(c, m)| panic!("the home is refused ({mode}): {c}: {m}"));
    assert_eq!(
        ask(&mut home, "MATCH (n) RETURN count(n) AS n"),
        Ok(Value::Int(0)),
        "the home database shows another's node ({mode})"
    );
    // `LOGON` takes no number: one it is given changes nothing of where the
    // session stands.
    let mut credential = vec![("namespace", Value::Int(i64::from(NUMBER)))];
    if let Some(who) = who {
        credential.extend([("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))]);
    }
    home.write_all(&msg(0x6B, Vec::new())).expect("logoff");
    assert_eq!(read(&mut home).0, 0x70, "LOGOFF ({mode})");
    home.write_all(&msg(0x6A, vec![map(&credential)])).expect("logon");
    if refusal(read(&mut home)).is_none() {
        assert_eq!(
            ask(&mut home, "MATCH (n) RETURN count(n) AS n"),
            Ok(Value::Int(0)),
            "a LOGON opened a database by its number ({mode})"
        );
    }
    // The control for the two questions below: a statement on the past is
    // answered, where it names no number.
    let mut sock = session(connect(), None, who).unwrap_or_else(|(c, m)| panic!("the home is refused ({mode}): {c}: {m}"));
    let at = bookmark(&mut sock);
    assert_eq!(
        ask(&mut sock, &format!("CALL engram.snapshot.run('{at}', 'MATCH (n) RETURN count(n) AS n') YIELD value RETURN value.n AS n")),
        Ok(Value::Int(0)),
        "the control: a statement on the past is answered ({mode})"
    );
    if !reads_namespaces {
        // No statement reads another namespace here, whatever it names.
        let mut used = |number: u32| told(ask(&mut sock, &format!("USE NAMESPACE {number} MATCH (n) RETURN count(n) AS n")), number);
        let by_statement = used(NUMBER);
        assert!(
            by_statement.as_ref().is_some_and(|(_, m)| m.contains("is not open to this session")),
            "a statement read a database by its number ({mode}): {by_statement:?}"
        );
        return;
    }
    // Where there is a registry, a number nothing is under is refused too,
    // and in the same words.
    assert_eq!(
        by_number,
        told(session(connect(), Some(NOTHING), who), NOTHING),
        "a session is told that a number is a database's ({mode})"
    );
    let used = |number: u32| {
        let mut sock = session(connect(), None, who).unwrap_or_else(|(c, m)| panic!("the home is refused ({mode}): {c}: {m}"));
        told(ask(&mut sock, &format!("USE NAMESPACE {number} MATCH (n) RETURN count(n) AS n")), number)
    };
    assert_eq!(used(BESIDE), None, "the control: a namespace it may read is read by its number ({mode})");
    let by_statement = used(NUMBER);
    assert!(
        by_statement.as_ref().is_some_and(|(_, m)| m.contains("is not open to this session")),
        "a statement read a database by its number ({mode}): {by_statement:?}"
    );
    assert_eq!(by_statement, used(NOTHING), "a statement is told that a number is a database's ({mode})");
    let in_the_past = |number: u32| {
        let mut sock = session(connect(), None, who).unwrap_or_else(|(c, m)| panic!("the home is refused ({mode}): {c}: {m}"));
        let at = bookmark(&mut sock);
        let inner = format!("USE NAMESPACE {number} MATCH (n) RETURN count(n) AS n");
        // A text that is run reads what the statement around it reads, and no
        // other namespace: that one reads one it may.
        let around = format!("CALL {{ USE NAMESPACE {BESIDE} MATCH (m) RETURN count(m) AS c }}");
        let q = format!("{around} CALL engram.snapshot.run('{at}', '{inner}') YIELD value RETURN value.n AS n");
        told(ask(&mut sock, &q), number)
    };
    assert_eq!(in_the_past(BESIDE), None, "the control: a namespace it may read is read in the past ({mode})");
    let by_snapshot = in_the_past(NUMBER);
    assert!(
        by_snapshot.as_ref().is_some_and(|(_, m)| m.contains("is not open to this statement")),
        "a statement on the past read a database by its number ({mode}): {by_snapshot:?}"
    );
    assert_eq!(by_snapshot, in_the_past(NOTHING), "a statement on the past is told that a number is a database's ({mode})");
}

/// A server of `text` over the store, whose configuration declares the
/// database's number as a namespace too.
fn serve(text: &str) -> SocketAddr {
    let text = format!(
        "{text}\n[[namespace]]\nrealm = 1\nnamespace = {NUMBER}\n[[namespace]]\nrealm = 1\nnamespace = {BESIDE}\n"
    );
    let security = SecurityConfig::parse(&text).expect("the configuration parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(security)),
        read_timeout: Some(Duration::from_secs(30)),
        ..ServerConfig::default()
    };
    let store = store_with_a_second_database();
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (store, Realm(1), Namespace(1)), cfg);
    });
    addr
}

fn over_tls(addr: SocketAddr) -> Stream {
    let sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    sock
}

/// An in-process connection, read and written as a socket is.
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

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A directory of the test's own, removed as it ends.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-databases-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons"] {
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

#[test]
fn with_authentication_off() {
    let addr = serve(&pki().unauthenticated_config());
    no_number_reaches_it("authentication off", None, true, || over_tls(addr));
}

/// A reader and writer of the whole realm, whose grants cover the number.
#[test]
fn with_authentication_on() {
    let d = Dir::new();
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.0.join("conf/pw.phc"), format!("{phc}\n")).expect("write");
    let text = format!(
        "[auth]\n\n{}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"write\"\nresource = \"realm:1\"\n\
         [[auth.local]]\nsubject = \"wren\"\nverifier = 'file:{}'\nrealms = [1]\nroles = [\"reader\"]\n",
        pki().tls_section(),
        lit(&d.0.join("conf/keystore")),
        lit(&d.0.join("conf/unlock")),
        lit(&d.0.join("audit")),
        lit(&d.0.join("beacons/beacons")),
        d.0.join("conf/pw.phc").display(),
    );
    let addr = serve(&text);
    no_number_reaches_it("authentication on", Some("wren"), true, || over_tls(addr));
}

/// The embedding's own mode, where any number a session names is opened: any
/// but a database's.
#[test]
fn with_no_security_configuration() {
    let store = store_with_a_second_database();
    let host = Host::start(move || (store, Realm(1), Namespace(1)), ServerConfig::default(), HostOptions::default())
        .expect("the host boots");
    let connect = || InProcess {
        c: host.connect().expect("an in-process connection"),
        replies: Vec::new(),
    };
    assert!(session(connect(), Some(NOTHING), None).is_ok(), "the control: any other number is opened");
    no_number_reaches_it("no security configuration", None, false, connect);
}
