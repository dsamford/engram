#![allow(clippy::disallowed_methods)]
//! `DROP NAMESPACE` as a crypto-shred (remediation plan NEW-3), over a real
//! socket against a server built from a configuration file, sealing at rest.
//!
//! A namespace's values are sealed under keys of its own, so one namespace
//! of a realm can be shredded and its siblings left exactly as they were:
//! the namespace's key is destroyed through the key ring's recorded,
//! resumable destruction (remediation plan NEW-8), its rows are queued for
//! compaction to drop and its files beside the segments are removed
//! (remediation plan L10), and from then on nothing of it opens, is written
//! or is served — while the sibling namespace of the same realm keeps every
//! value, every file and every answer. Like `DESTROY KEYS`, it is irreversible
//! and waits for a second key administrator.
//!
//! What a drop leaves in the server's own records — `SHOW NAMESPACES`, the
//! graph's column catalogue — and `DROP REALM`, which retires a tenant whole,
//! are read in the shipped binary, before a restart and after it.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::{AtRest, Store};
use engram_test_tls::{Stream, pki};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dirs(PathBuf);

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-dropns-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "export", "secrets", "data"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dirs(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn verifier(&self, name: &str) -> String {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
            .expect("hash");
        let p = self.p(&format!("secrets/{name}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write");
        format!("'file:{}'", p.display())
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

/// Two key administrators, a security administrator, realm 7's administrator
/// and a user of realm 7. Realm 7 serves two namespaces: 1, the default, and
/// 2, the one dropped. The server serves TLS, as a deployment does, and the
/// administrators work over it with `admin_step_up` off.
fn config(d: &Dirs, extra: &str) -> SecurityConfig {
    let mut text = format!(
        "[auth]\nadmin_step_up = false\n{extra}\n\
         {}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [[namespace]]\nrealm = 7\nnamespace = 2\n",
        pki().tls_section(),
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        lit(&d.p("export/audit.jsonl")),
    );
    for (who, realms, roles) in [
        ("sec", "[]", "[\"security_admin\"]"),
        ("kate", "[]", "[\"key_admin\"]"),
        ("omar", "[]", "[\"key_admin\"]"),
        ("tad", "[7]", "[\"tenant_admin:7\"]"),
        ("alice", "[7]", "[]"),
    ] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = {realms}\nroles = {roles}\n",
            d.verifier(who)
        ));
    }
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

/// A server over a paged directory with its WAL, sealing at rest, whose
/// maintenance ticks fast, so a graph's range index reaches disk as a
/// sidecar the drop must take with it.
fn serve(sec: SecurityConfig, data: &Path) -> (SocketAddr, Arc<AtRest>, Store) {
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let at_rest = AtRest::new(ring, Arc::new(engram_server::unix_ms));
    let (store, cache) =
        Store::open_paged_dir_with_wal_with(data, 4 << 20, &data.join("engram.wal"), Some(Arc::clone(&at_rest)))
            .expect("open paged");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        seal_after_versions: 64,
        compact_after_segments: 2,
        paged_dir: Some(data.to_path_buf()),
        paged_spill_cache: Some(cache),
        maintenance_tick: Duration::from_millis(150),
        ..ServerConfig::default()
    };
    let served = store.clone();
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (served, Realm(7), Namespace(1)), cfg);
    });
    (addr, at_rest, store)
}

// ─── The shipped binary, across a restart ───────────────────────────────────

/// The configuration file the shipped binary starts from, under dual
/// control: a server administrator, two key administrators, the
/// administrators of realms 7 and 8, and a user of each. Realm 7 serves
/// namespace 1 from the file; every other namespace is declared by
/// statement. The server serves TLS, as a deployment does, and the
/// administrators work over it with `admin_step_up` off.
fn binary_config(d: &Dirs) -> PathBuf {
    let mut text = format!(
        "[auth]\nadmin_step_up = false\n\n{}\n[[namespace]]\nrealm = 7\nnamespace = 1\n",
        pki().tls_section()
    );
    for (who, realms, roles) in [
        ("sam", "[]", "[\"server_admin\"]"),
        ("kate", "[]", "[\"key_admin\"]"),
        ("omar", "[]", "[\"key_admin\"]"),
        ("tad", "[7]", "[\"tenant_admin:7\"]"),
        ("ted", "[8]", "[\"tenant_admin:8\"]"),
        ("alice", "[7]", "[]"),
        ("bob", "[8]", "[]"),
    ] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = {realms}\nroles = {roles}\n",
            d.verifier(who)
        ));
    }
    let p = d.p("conf/engram.toml");
    std::fs::write(&p, text).expect("write the configuration");
    p
}

/// A running `engram-server` and what it says on stderr.
struct Server {
    child: Child,
    lines: Receiver<String>,
    said: Vec<String>,
    addr: SocketAddr,
}

impl Server {
    fn start(config: &Path, data: &Path) -> Server {
        // The operator step after a kill: the dead server's lock.
        let _ = std::fs::remove_file(data.join(engram_store::dirlock::LOCK_FILE));
        let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .arg("127.0.0.1:0")
            .arg("--data-dir")
            .arg(data)
            .arg("--config")
            .arg(config)
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn the server");
        let (tx, lines) = channel();
        let err = child.stderr.take().expect("stderr");
        std::thread::spawn(move || {
            for l in BufReader::new(err).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        let mut s = Server {
            child,
            lines,
            said: Vec::new(),
            addr: "127.0.0.1:1".parse().expect("addr"),
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        let line = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match s.lines.recv_timeout(left) {
                Ok(l) if l.contains("listening on") => break l,
                Ok(l) => s.said.push(l),
                Err(_) => {
                    let _ = s.child.kill();
                    panic!("the server never said it was listening:\n{}", s.said.join("\n"));
                }
            }
        };
        let addr = line.rsplit("://").next().expect("an address").trim();
        s.addr = addr.parse().expect("the listening address");
        s
    }

    fn kill(self) {
        drop(self);
        std::thread::sleep(Duration::from_millis(200));
    }
}

impl Drop for Server {
    /// A failing test never leaves a server running.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Realm `realm`'s staff role, made by its administrator `by` and granted to
/// `user`: read, write and schema in every namespace of the realm.
fn staff_of(addr: SocketAddr, by: &str, realm: u32, user: &str) {
    let mut admin = session(addr, by);
    ok(&mut admin, &format!("CREATE ROLE staff FOR REALM {realm}"));
    for right in ["READ", "WRITE", "SCHEMA"] {
        ok(&mut admin, &format!("GRANT {right} ON REALM {realm} TO staff"));
    }
    ok(&mut admin, &format!("GRANT ROLE staff FOR REALM {realm} TO USER '{user}'"));
}

/// A session of `who` on namespace `ns` of `realm`.
fn session_on(addr: SocketAddr, who: &str, realm: i64, ns: i64) -> Stream {
    let (tag, f, sock) = try_logon(addr, who, &[("realm", Value::Int(realm)), ("namespace", Value::Int(ns))]);
    assert_eq!(tag, 0x70, "{who} logs on to {realm}/{ns}: {f:?}");
    sock
}

/// Whether a new session of `who` on `realm/ns` is refused.
fn logon_refused(addr: SocketAddr, who: &str, realm: i64, ns: i64) -> bool {
    try_logon(addr, who, &[("realm", Value::Int(realm)), ("namespace", Value::Int(ns))]).0 != 0x70
}

/// `asked`, by key administrator kate, approved by omar.
fn approved(addr: SocketAddr, asked: &str) {
    let mut kate = session(addr, "kate");
    let rows = ok(&mut kate, asked);
    assert_eq!(rows[0][1], s("pending"), "{asked} waits for a second key administrator: {rows:?}");
    let Value::Str(id) = rows[0][0].clone() else {
        panic!("a request id: {rows:?}");
    };
    let mut omar = session(addr, "omar");
    let done = ok(&mut omar, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(done[0][1], s("executed"), "{asked}: {done:?}");
}

/// `SHOW NAMESPACES`, as the server administrator reads it: each row's
/// realm, namespace and the rest of its columns.
fn namespaces(addr: SocketAddr) -> Vec<Vec<Value>> {
    ok(&mut session(addr, "sam"), "SHOW NAMESPACES")
}

/// The rows of `listed` for coordinate `realm/ns`.
fn rows_for(listed: &[Vec<Value>], realm: i64, ns: i64) -> Vec<Vec<Value>> {
    listed
        .iter()
        .filter(|r| r.first() == Some(&Value::Int(realm)) && r.get(1) == Some(&Value::Int(ns)))
        .cloned()
        .collect()
}

/// The graphs `SHOW ENCRYPTED PROPERTIES` lists a property of, as a key
/// administrator reads it — every graph's — with each property's state.
fn encrypted(addr: SocketAddr, on: &str) -> Vec<(String, String, String)> {
    ok(&mut session(addr, "kate"), &format!("SHOW ENCRYPTED PROPERTIES{on}"))
        .into_iter()
        .map(|r| {
            let t = |i: usize| match r.get(i) {
                Some(Value::Str(v)) => v.clone(),
                other => format!("{other:?}"),
            };
            (t(0), t(1), t(7))
        })
        .collect()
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

fn read_one(sock: &mut impl Read) -> (u8, Vec<Value>) {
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
            return (tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect());
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

fn field(fields: &[Value], name: &str) -> String {
    match fields.first() {
        Some(Value::Map(m)) => match m.get(name) {
            Some(Value::Str(c)) => c.clone(),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

/// LOGON as `who`, its HELLO naming `hello`: the reply's tag and fields.
fn try_logon(addr: SocketAddr, who: &str, hello: &[(&str, Value)]) -> (u8, Vec<Value>, Stream) {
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
    sock.write_all(&msg(0x01, vec![map(hello)])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70, "HELLO");
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    let (tag, f) = read_one(&mut sock);
    (tag, f, sock)
}

fn session(addr: SocketAddr, who: &str) -> Stream {
    let (tag, f, sock) = try_logon(addr, who, &[]);
    assert_eq!(tag, 0x70, "{who} logs on: {f:?}");
    sock
}

/// A session of `who` on namespace `ns` of realm 7.
fn session_in(addr: SocketAddr, who: &str, ns: i64) -> Stream {
    let (tag, f, sock) = try_logon(addr, who, &[("realm", Value::Int(7)), ("namespace", Value::Int(ns))]);
    assert_eq!(tag, 0x70, "{who} logs on to 7/{ns}: {f:?}");
    sock
}

fn run(sock: &mut Stream, q: &str) -> Result<Vec<Vec<Value>>, (String, String)> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_one(sock);
    if tag != 0x70 {
        let failure = (field(&f, "code"), field(&f, "message"));
        assert_eq!(read_one(sock).0, 0x7E, "PULL after a failure is IGNORED");
        sock.write_all(&msg(0x0F, vec![])).expect("reset");
        assert_eq!(read_one(sock).0, 0x70, "RESET");
        return Err(failure);
    }
    let mut rows = Vec::new();
    loop {
        let (tag, f) = read_one(sock);
        match tag {
            0x71 => rows.push(match f.into_iter().next() {
                Some(Value::List(l)) => l.to_vec(),
                other => panic!("a record that is not a list: {other:?}"),
            }),
            0x70 => return Ok(rows),
            other => panic!("unexpected 0x{other:02X} while pulling {q}"),
        }
    }
}

fn ok(sock: &mut Stream, q: &str) -> Vec<Vec<Value>> {
    run(sock, q).unwrap_or_else(|(c, m)| panic!("{q}: {c}: {m}"))
}

fn refused(sock: &mut Stream, q: &str) -> (String, String) {
    match run(sock, q) {
        Ok(rows) => panic!("{q} was answered: {rows:?}"),
        Err(e) => e,
    }
}

const FORBIDDEN: &str = "Neo.ClientError.Security.Forbidden";
const SEMANTIC: &str = "Neo.ClientError.Statement.SemanticError";

fn wait_until(what: &str, within: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + within;
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen within {within:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Every file in `dir` named for the graph `7/ns`: a range-index, derived or
/// retrieval sidecar.
fn sidecars_of(dir: &Path, ns: u32) -> Vec<String> {
    let coord = format!("{:08x}{ns:08x}", 7u32);
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .expect("read dir")
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter(|n| {
            ["idx-", "derived-", "vec-", "rvec-"]
                .iter()
                .any(|k| n.strip_prefix(k).is_some_and(|rest| rest.starts_with(&coord)))
        })
        .collect();
    v.sort();
    v
}

/// Realm 7's staff role, granted to alice: she reads, writes and declares
/// indexes in every namespace of realm 7.
fn staff(addr: SocketAddr) {
    let mut tad = session(addr, "tad");
    ok(&mut tad, "CREATE ROLE staff FOR REALM 7");
    ok(&mut tad, "GRANT READ ON REALM 7 TO staff");
    ok(&mut tad, "GRANT WRITE ON REALM 7 TO staff");
    ok(&mut tad, "GRANT SCHEMA ON REALM 7 TO staff");
    ok(&mut tad, "GRANT ROLE staff TO USER 'alice'");
}

/// Each namespace's documents, an index over them, and a read that builds
/// it: one says "one", the other "two".
fn documents(one: &mut Stream, two: &mut Stream) {
    for (c, word) in [(&mut *one, "one"), (&mut *two, "two")] {
        ok(c, "CREATE INDEX secret_v FOR (n:Secret) ON (n.v)");
        ok(c, &format!("UNWIND range(0, 199) AS i CREATE (:Secret {{v: i, word: '{word}'}})"));
        assert_eq!(
            ok(c, "MATCH (n:Secret) WHERE n.v > 10 RETURN count(n)"),
            vec![vec![Value::Int(189)]],
            "{word}"
        );
    }
}

/// Each namespace's embedded documents, a vector index over them, and the
/// reads that build it and their label's membership — whose files the
/// maintenance pass writes beside the segments: a retrieval sidecar (`vec-`)
/// and a derived one (`derived-`).
fn embeddings(one: &mut Stream, two: &mut Stream) {
    for c in [&mut *one, &mut *two] {
        ok(c, "CREATE VECTOR INDEX emb FOR (d:Doc) ON d.e");
        ok(c, "UNWIND range(0, 39) AS i CREATE (:Doc {i: i, e: [toFloat(i % 7), toFloat(i % 5), 1.0, toFloat(i % 3)]})");
        ok(c, "CALL db.index.vector.queryNodes('emb', 3, [1.0, 2.0, 1.0, 0.0]) YIELD node RETURN count(node)");
        ok(c, "MATCH (d:Doc) RETURN count(d)");
    }
}

/// Which kinds of sidecar `files` holds.
fn kinds(files: &[String]) -> Vec<&'static str> {
    ["idx-", "derived-", "vec-"]
        .into_iter()
        .filter(|k| files.iter().any(|f| f.starts_with(k)))
        .collect()
}

/// What a namespace answers, as its own session reads it.
fn words(c: &mut Stream) -> Vec<Vec<Value>> {
    ok(c, "MATCH (n:Secret) WHERE n.v < 2 RETURN n.word ORDER BY n.v")
}

/// How many rows the store holds of graph `7/ns` — its nodes, their label
/// memberships and index entries, and its dictionary — read by key alone, so
/// a dropped namespace's rows are counted while they are still there, though
/// none of them opens. Read under that graph's own key view: once the server's boot completes its store refuses a read with no
/// key view, a test's as much as a forgotten thread's.
fn rows_of(store: &Store, ns: u32) -> usize {
    engram_store::with_key_view(engram_store::MaintenanceView::graph(Realm(7), Namespace(ns)), || {
        [Kind::NODE, Kind::INDEX_ENTRY, Kind::KV]
            .into_iter()
            .map(|kind| {
                let prefix = KeyPrefix {
                    realm: Realm(7),
                    namespace: Namespace(ns),
                    kind,
                    partition: Partition(0),
                };
                store.scan_bodies_prefix(&prefix, b"").len()
            })
            .sum()
    })
}

/// The audit export's line recording `needle`, once the export holds it.
fn exported(d: &Dirs, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = d.export();
        if let Some(line) = text.lines().find(|l| l.contains(needle)) {
            return line.to_string();
        }
        assert!(Instant::now() < deadline, "no {needle} in the audit export:\n{text}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The key record of the drop of namespace 2 of realm 7, as the export has
/// it: naming the realm and the namespace.
fn the_drop_is_on_the_record(d: &Dirs) {
    let key = exported(d, "\"op\":\"drop namespace\"");
    assert!(key.contains("\"key_realm\":7"), "the drop's record names the realm: {key}");
    assert!(key.contains("\"namespace\":2"), "the drop's record names the namespace: {key}");
}

#[test]
fn drop_namespace_shreds_one_namespace_and_leaves_its_sibling() {
    let d = Dirs::new("shred");
    let data = d.p("data");
    let (addr, at_rest, store) = serve(config(&d, "dual_control = false"), &data);
    staff(addr);
    let mut one = session_in(addr, "alice", 1);
    let mut two = session_in(addr, "alice", 2);
    documents(&mut one, &mut two);
    embeddings(&mut one, &mut two);
    // A write left in the tail: the maintenance pass persists each graph's
    // range and vector indexes once the tail holds still across a tick, and
    // its derived bases once its sealed set does.
    ok(&mut one, "CREATE (:Other {x: 1})");
    wait_until(
        "both namespaces' range-index, derived and vector sidecars on disk",
        Duration::from_secs(60),
        || [1, 2].iter().all(|ns| kinds(&sidecars_of(&data, *ns)) == ["idx-", "derived-", "vec-"]),
    );
    assert_eq!(words(&mut two), vec![vec![s("two")], vec![s("two")]]);
    // The control: both namespaces' rows are in the store before the drop.
    assert!(rows_of(&store, 2) > 0, "the control: namespace 2's rows are in the store");
    let sibling_rows = rows_of(&store, 1);
    assert!(sibling_rows > 0, "the control: namespace 1's rows are in the store");

    let mut kate = session(addr, "kate");
    let mut sec = session(addr, "sec");
    let (c, _) = refused(&mut sec, "DROP NAMESPACE 2 FOR REALM 7");
    assert_eq!(c, FORBIDDEN, "a namespace's keys are the key administrator's");
    let (c, _) = refused(&mut kate, "DROP NAMESPACE 5 FOR REALM 0");
    assert_eq!(c, SEMANTIC, "the server's own realm is never shredded");
    let rows = ok(&mut kate, "DROP NAMESPACE 2 FOR REALM 7");
    assert_eq!(rows[0][0], Value::Int(7), "{rows:?}");
    assert_eq!(rows[0][1], Value::Int(2), "{rows:?}");

    // Namespace 2 is gone: its open session is refused, and so is a new one.
    let (c, _) = refused(&mut two, "MATCH (n:Secret) RETURN n.word LIMIT 1");
    assert_eq!(c, FORBIDDEN, "a statement on the dropped namespace");
    let (c, _) = refused(&mut two, "CREATE (:Secret {word: 'again'})");
    assert_eq!(c, FORBIDDEN, "a write to the dropped namespace");
    let (tag, f, _) = try_logon(addr, "alice", &[("realm", Value::Int(7)), ("namespace", Value::Int(2))]);
    assert_ne!(tag, 0x70, "a session opened the dropped namespace: {f:?}");
    let (c, _) = refused(&mut kate, "DROP NAMESPACE 2 FOR REALM 7");
    assert_eq!(c, SEMANTIC, "a namespace is dropped once");

    // Its files beside the segments went with its key, and its rows leave
    // the store at the maintenance pass the drop asks for.
    assert_eq!(sidecars_of(&data, 2), Vec::<String>::new(), "a sidecar of the dropped namespace is still on disk");
    wait_until("the dropped namespace's rows dropped at the maintenance pass", Duration::from_secs(30), || {
        rows_of(&store, 2) == 0
    });
    the_drop_is_on_the_record(&d);
    let statement = exported(&d, "\"command\":\"DROP NAMESPACE\"");
    assert!(statement.contains("\"statement\":"), "and so is its statement: {statement}");
    let ring = at_rest.ring();
    assert!(ring.is_namespace_dropped(Realm(7), Namespace(2)).expect("asks"), "its key is destroyed");

    // Namespace 1 of the same realm is untouched: its key, its files and
    // every answer, its writes too.
    assert!(!ring.is_shredded(Realm(7)).expect("asks"), "the realm itself is not shredded");
    assert!(!ring.is_namespace_dropped(Realm(7), Namespace(1)).expect("asks"));
    assert_eq!(
        kinds(&sidecars_of(&data, 1)),
        ["idx-", "derived-", "vec-"],
        "the sibling's range-index, derived and vector sidecars stay: {:?}",
        sidecars_of(&data, 1)
    );
    assert_eq!(rows_of(&store, 1), sibling_rows, "the sibling's rows went with the dropped namespace's");
    assert_eq!(words(&mut one), vec![vec![s("one")], vec![s("one")]], "the sibling answers as before");
    ok(&mut one, "CREATE (:Secret {v: 1000, word: 'still writing'})");
    let mut again = session_in(addr, "alice", 1);
    assert_eq!(
        ok(&mut again, "MATCH (n:Secret) WHERE n.v > 10 RETURN count(n)"),
        vec![vec![Value::Int(190)]],
        "a new session of the sibling"
    );
}

#[test]
fn drop_namespace_needs_a_second_approver() {
    let d = Dirs::new("dual");
    let data = d.p("data");
    let (addr, at_rest, _store) = serve(config(&d, ""), &data);
    staff(addr);
    let mut one = session_in(addr, "alice", 1);
    let mut two = session_in(addr, "alice", 2);
    documents(&mut one, &mut two);

    let mut kate = session(addr, "kate");
    let mut omar = session(addr, "omar");
    let mut sec = session(addr, "sec");
    let rows = ok(&mut kate, "DROP NAMESPACE 2 FOR REALM 7");
    assert_eq!(rows[0][1], s("pending"), "one key administrator's word is a request: {rows:?}");
    let Value::Str(id) = rows[0][0].clone() else {
        panic!("a request id: {rows:?}");
    };
    // Nothing is destroyed yet.
    assert_eq!(words(&mut two), vec![vec![s("two")], vec![s("two")]]);
    let (c, _) = refused(&mut kate, "DROP NAMESPACE 2 FOR REALM 7");
    assert_eq!(c, SEMANTIC, "one request at a time");
    let listed = ok(&mut omar, "SHOW REQUESTS");
    assert!(
        listed.iter().any(|r| r[0] == s(&id) && r[1] == s("DROP NAMESPACE 2 FOR REALM 7")),
        "{listed:?}"
    );

    let (c, m) = refused(&mut kate, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(c, FORBIDDEN, "the requester cannot approve: {m}");
    let (c, _) = refused(&mut sec, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(c, FORBIDDEN, "nor can someone without the right");
    assert_eq!(words(&mut two), vec![vec![s("two")], vec![s("two")]], "still nothing destroyed");
    assert!(!at_rest.ring().is_namespace_dropped(Realm(7), Namespace(2)).expect("asks"));

    let done = ok(&mut omar, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(done[0][1], s("executed"));
    assert!(at_rest.ring().is_namespace_dropped(Realm(7), Namespace(2)).expect("asks"));
    let (c, _) = refused(&mut two, "MATCH (n:Secret) RETURN n.word LIMIT 1");
    assert_eq!(c, FORBIDDEN, "the dropped namespace");
    assert_eq!(words(&mut one), vec![vec![s("one")], vec![s("one")]], "its sibling");
    let (c, _) = refused(&mut omar, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(c, SEMANTIC, "a request runs once");

    // On the record: the request, its approval, and the destruction, each
    // naming the realm and the namespace.
    the_drop_is_on_the_record(&d);
    let target = "\"target\":\"DROP NAMESPACE 2 FOR REALM 7\"";
    let request = exported(&d, "\"op\":\"request DROP NAMESPACE\"");
    assert!(request.contains(target), "the request names what it asks: {request}");
    let approval = exported(&d, "\"op\":\"approve DROP NAMESPACE\"");
    assert!(approval.contains(target), "and so does its approval: {approval}");
}

/// A namespace declared by `CREATE NAMESPACE` and then dropped stays
/// declared — its number is retired, never served again — and `SHOW
/// NAMESPACES` says it is dropped, before a restart and after it, while its
/// sibling reads live.
#[test]
fn show_namespaces_lists_a_dropped_namespace_as_dropped() {
    let d = Dirs::new("listed");
    let config = binary_config(&d);
    let srv = Server::start(&config, &d.p("data"));
    ok(&mut session(srv.addr, "sam"), "CREATE NAMESPACE 2 AS OVERLAY FOR REALM 7");
    staff_of(srv.addr, "tad", 7, "alice");
    for ns in [1, 2] {
        ok(&mut session_on(srv.addr, "alice", 7, ns), "CREATE (:Secret {word: 'kept'})");
    }
    approved(srv.addr, "DROP NAMESPACE 2 FOR REALM 7");
    assert!(logon_refused(srv.addr, "alice", 7, 2), "the control: the namespace is dropped");

    let live = vec![vec![Value::Int(7), Value::Int(1), s("tenant"), s("live")]];
    let dropped = vec![vec![Value::Int(7), Value::Int(2), s("tenant"), s("dropped")]];
    let listed = namespaces(srv.addr);
    assert_eq!(rows_for(&listed, 7, 2), dropped, "the dropped namespace is not listed dropped: {listed:?}");
    assert_eq!(rows_for(&listed, 7, 1), live, "its sibling: {listed:?}");
    srv.kill();

    let srv = Server::start(&config, &d.p("data"));
    let listed = namespaces(srv.addr);
    assert_eq!(rows_for(&listed, 7, 2), dropped, "after a restart: {listed:?}");
    assert_eq!(rows_for(&listed, 7, 1), live, "its sibling after a restart: {listed:?}");
    assert!(logon_refused(srv.addr, "alice", 7, 2), "the dropped namespace after a restart");
    let words = ok(&mut session_on(srv.addr, "alice", 7, 1), "MATCH (n:Secret) RETURN n.word");
    assert_eq!(words, vec![vec![s("kept")]], "the sibling after a restart");
    srv.kill();
}

/// A dropped namespace's column keys are destroyed with it, and its graph's
/// column catalogue goes too: `SHOW ENCRYPTED PROPERTIES` lists none of its
/// properties — not as `SHREDDED`, not at all — before a restart or after
/// it, while the sibling's stay as they were.
#[test]
fn a_dropped_namespaces_encrypted_properties_are_not_listed_after_the_drop() {
    let d = Dirs::new("columns");
    let config = binary_config(&d);
    let srv = Server::start(&config, &d.p("data"));
    ok(&mut session(srv.addr, "sam"), "CREATE NAMESPACE 2 AS OVERLAY FOR REALM 7");
    staff_of(srv.addr, "tad", 7, "alice");
    let mut tad = session(srv.addr, "tad");
    for (ns, key) in [(1, "pay"), (2, "hr")] {
        ok(&mut tad, &format!("CREATE COLUMN KEY {key} ON GRAPH 7/{ns}"));
        ok(&mut tad, &format!("ALTER PROPERTY salary ON GRAPH 7/{ns} ENCRYPT WITH KEY {key}"));
        ok(&mut tad, &format!("ALTER PROPERTY badge ON GRAPH 7/{ns} ENCRYPT WITH KEY {key} MODE SEARCHABLE"));
        ok(
            &mut session_on(srv.addr, "alice", 7, ns),
            "CREATE (:P {name: 'ann', salary: 'sealed', badge: 'B-1'})",
        );
    }
    let sibling = vec![
        ("7/1".to_string(), "badge".to_string(), "ACTIVE".to_string()),
        ("7/1".to_string(), "salary".to_string(), "ACTIVE".to_string()),
    ];
    let before = encrypted(srv.addr, "");
    assert_eq!(before.len(), 4, "the control: both graphs' properties are listed: {before:?}");
    approved(srv.addr, "DROP NAMESPACE 2 FOR REALM 7");

    let shown = encrypted(srv.addr, " ON GRAPH 7/2");
    assert_eq!(shown, vec![], "the dropped graph's encrypted properties are listed after its drop");
    let mut every = encrypted(srv.addr, "");
    every.sort();
    assert_eq!(every, sibling, "every graph's, after the drop");
    srv.kill();

    let srv = Server::start(&config, &d.p("data"));
    let shown = encrypted(srv.addr, " ON GRAPH 7/2");
    assert_eq!(shown, vec![], "the dropped graph's encrypted properties are listed after a restart");
    let mut every = encrypted(srv.addr, "");
    every.sort();
    assert_eq!(every, sibling, "every graph's, after a restart");
    // The sibling's columns are installed and written as before.
    ok(&mut session_on(srv.addr, "alice", 7, 1), "CREATE (:P {name: 'bob', salary: 'second', badge: 'B-2'})");
    srv.kill();
}

/// `DROP REALM r` retires a tenant whole, under dual control: every key of
/// the realm is destroyed, as `DESTROY KEYS` destroys them, so every one of
/// its namespaces is refused; the namespaces declared for it by statement
/// are declared no more from the next start, and its graphs' column
/// catalogue goes; no namespace is declared for it again. Another realm's
/// namespaces keep everything.
#[test]
fn drop_realm_shreds_every_namespace_and_frees_its_declaration() {
    let d = Dirs::new("realm");
    let config = binary_config(&d);
    let srv = Server::start(&config, &d.p("data"));
    let mut sam = session(srv.addr, "sam");
    for (ns, realm) in [(3, 8), (4, 8), (2, 7)] {
        ok(&mut sam, &format!("CREATE NAMESPACE {ns} AS OVERLAY FOR REALM {realm}"));
    }
    staff_of(srv.addr, "tad", 7, "alice");
    staff_of(srv.addr, "ted", 8, "bob");
    for (who, realm, ns) in [("alice", 7, 1), ("alice", 7, 2), ("bob", 8, 3), ("bob", 8, 4)] {
        ok(&mut session_on(srv.addr, who, realm, ns), &format!("CREATE (:Secret {{word: '{realm}/{ns}'}})"));
    }
    let mut ted = session(srv.addr, "ted");
    ok(&mut ted, "CREATE COLUMN KEY hr ON GRAPH 8/3");
    ok(&mut ted, "ALTER PROPERTY salary ON GRAPH 8/3 ENCRYPT WITH KEY hr");
    let mut held = session_on(srv.addr, "bob", 8, 3);
    assert_eq!(ok(&mut held, "MATCH (n:Secret) RETURN n.word"), vec![vec![s("8/3")]], "the control");
    let columns = encrypted(srv.addr, " ON GRAPH 8/3");
    assert!(
        columns.iter().any(|(g, p, _)| g == "8/3" && p == "salary"),
        "the control: 8/3's encrypted salary is listed before the drop: {columns:?}"
    );

    approved(srv.addr, "DROP REALM 8");

    // Every namespace of realm 8 is refused, an open session's statement and
    // a new session alike; realm 7 is untouched.
    let (c, _) = refused(&mut held, "MATCH (n:Secret) RETURN n.word");
    assert_eq!(c, FORBIDDEN, "a statement in the dropped realm");
    for ns in [3, 4] {
        assert!(logon_refused(srv.addr, "bob", 8, ns), "a new session on 8/{ns}");
    }
    for ns in [1, 2] {
        let words = ok(&mut session_on(srv.addr, "alice", 7, ns), "MATCH (n:Secret) RETURN n.word");
        assert_eq!(words, vec![vec![s(&format!("7/{ns}"))]], "realm 7's namespace {ns}");
    }
    // Until the next start its namespaces are listed shredded; its graphs'
    // column catalogue is gone already.
    let listed = namespaces(srv.addr);
    for ns in [3, 4] {
        assert_eq!(
            rows_for(&listed, 8, ns),
            vec![vec![Value::Int(8), Value::Int(ns), s("tenant"), s("shredded")]],
            "{listed:?}"
        );
    }
    let columns = encrypted(srv.addr, "");
    assert!(columns.iter().all(|(g, _, _)| !g.starts_with("8/")), "the dropped realm's columns are listed: {columns:?}");
    // No namespace is declared for it again, and it is dropped once.
    let (c, m) = refused(&mut sam, "CREATE NAMESPACE 5 AS OVERLAY FOR REALM 8");
    assert_eq!(c, SEMANTIC, "a namespace declared for the dropped realm: {m}");
    let mut kate = session(srv.addr, "kate");
    let (c, m) = refused(&mut kate, "DROP REALM 8");
    assert_eq!(c, SEMANTIC, "a realm is dropped once: {m}");
    let (c, _) = refused(&mut kate, "DESTROY KEYS FOR REALM 8");
    assert_eq!(c, SEMANTIC, "and its keys are destroyed already");
    let (c, _) = refused(&mut kate, "DROP REALM 0");
    assert_eq!(c, SEMANTIC, "the server's own realm is never dropped");
    srv.kill();

    // From the next start the namespaces declared for realm 8 are declared
    // no more; realm 7's are, and answer as before.
    let srv = Server::start(&config, &d.p("data"));
    let listed = namespaces(srv.addr);
    assert!(listed.iter().all(|r| r.first() != Some(&Value::Int(8))), "the dropped realm's declarations: {listed:?}");
    for ns in [1, 2] {
        assert_eq!(rows_for(&listed, 7, ns).len(), 1, "realm 7's namespace {ns}: {listed:?}");
        let words = ok(&mut session_on(srv.addr, "alice", 7, ns), "MATCH (n:Secret) RETURN n.word");
        assert_eq!(words, vec![vec![s(&format!("7/{ns}"))]], "realm 7's namespace {ns} after a restart");
    }
    for ns in [3, 4] {
        assert!(logon_refused(srv.addr, "bob", 8, ns), "8/{ns} after a restart");
    }
    let columns = encrypted(srv.addr, "");
    assert!(
        columns.iter().all(|(g, _, _)| !g.starts_with("8/")),
        "the dropped realm's columns are listed after a restart: {columns:?}"
    );
    let (c, _) = refused(&mut session(srv.addr, "sam"), "CREATE NAMESPACE 3 AS OVERLAY FOR REALM 8");
    assert_eq!(c, SEMANTIC, "a namespace declared for the dropped realm after a restart");
    srv.kill();
}
