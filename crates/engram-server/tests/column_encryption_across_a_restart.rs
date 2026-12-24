#![allow(clippy::disallowed_methods)]
//! Column encryption in the shipped binary (security milestone §6.5): a
//! column encrypted by statement stays encrypted, granted and searchable
//! across a restart — the catalogue reinstalls it on the graph before the
//! first statement — and its values reach no file.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_test_tls::{Stream, pki};

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let root = std::env::temp_dir().join(format!("engram-col-bin-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("data")).expect("dir");
        std::fs::create_dir_all(root.join("secrets")).expect("dir");
        Scratch(root)
    }
    fn data(&self) -> PathBuf {
        self.0.join("data")
    }
    fn verifier(&self, who: &str) -> String {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
            .expect("hash");
        let p = self.0.join("secrets").join(format!("{who}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write");
        format!("'file:{}'", p.display())
    }
    /// A configuration with `accounts` — `(subject, realms, roles)` — and
    /// realm 7 served. The server serves TLS, as a deployment does, and these
    /// tests administer over it with `admin_step_up` off.
    fn config(&self, auth: &str, accounts: &[(&str, &str, &str)], rest: &str) -> PathBuf {
        let mut text = format!(
            "[auth]\nadmin_step_up = false\n{auth}\n{}\n{rest}\n[[namespace]]\nrealm = 7\nnamespace = 1\n",
            pki().tls_section()
        );
        for (who, realms, roles) in accounts {
            text.push_str(&format!(
                "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = {realms}\nroles = {roles}\n",
                self.verifier(who)
            ));
        }
        let p = self.0.join("engram.toml");
        std::fs::write(&p, text).expect("write");
        p
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A running server and what it says on stderr.
struct Server {
    child: Child,
    lines: Receiver<String>,
    said: Vec<String>,
    addr: SocketAddr,
}

impl Server {
    fn start(config: &Path, data: &Path) -> Server {
        Server::start_with(config, data, &[])
    }

    /// [`Server::start`] with `args` on its command line as well.
    fn start_with(config: &Path, data: &Path, args: &[&str]) -> Server {
        // The operator step after a kill: the dead server's lock (see the
        // durability lane).
        let _ = std::fs::remove_file(data.join(engram_store::dirlock::LOCK_FILE));
        let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .arg("127.0.0.1:0")
            .arg("--data-dir")
            .arg(data)
            .arg("--config")
            .arg(config)
            .args(args)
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
        let line = s.wait_for("listening on", Duration::from_secs(60));
        let addr = line.rsplit("://").next().expect("an address").trim();
        s.addr = addr.parse().expect("the listening address");
        s
    }

    /// The next line containing `needle`, within `within`.
    fn wait_for(&mut self, needle: &str, within: Duration) -> String {
        match self.next_matching(needle, within) {
            Some(l) => l,
            None => {
                let _ = self.child.kill();
                panic!("the server never said {needle:?}:\n{}", self.said.join("\n"));
            }
        }
    }

    fn next_matching(&mut self, needle: &str, within: Duration) -> Option<String> {
        let deadline = Instant::now() + within;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(l) => {
                    self.said.push(l.clone());
                    if l.contains(needle) {
                        return Some(l);
                    }
                }
                Err(_) => return None,
            }
        }
    }

    fn kill(self) {
        drop(self);
        std::thread::sleep(Duration::from_millis(200));
    }
}

impl Drop for Server {
    /// A failing test never leaves a server running — one that did would hold
    /// the test's output open and hang whatever reads it.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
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

/// LOGON as `who` with `password`: the reply tag and the connection.
fn logon(addr: SocketAddr, who: &str, password: &str) -> (u8, Stream) {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70);
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s(password))])],
    ))
    .expect("logon");
    (read_one(&mut sock).0, sock)
}

fn session(addr: SocketAddr, who: &str) -> Stream {
    let (tag, sock) = logon(addr, who, "pw");
    assert_eq!(tag, 0x70, "{who} logs on");
    sock
}

/// RUN + PULL, asserting success: the records.
fn ok(sock: &mut Stream, q: &str) -> Vec<Vec<Value>> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_one(sock);
    assert_eq!(tag, 0x70, "{q}: {f:?}");
    let mut rows = Vec::new();
    loop {
        let (tag, f) = read_one(sock);
        match tag {
            0x71 => rows.push(match f.into_iter().next() {
                Some(Value::List(l)) => l.to_vec(),
                other => panic!("{other:?}"),
            }),
            0x70 => return rows,
            other => panic!("unexpected 0x{other:02X}"),
        }
    }
}

/// RUN + PULL: the records, or the FAILURE as `code: message` — the session
/// RESET after it, as a driver resets one.
fn run(sock: &mut Stream, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_one(sock);
    if tag == 0x7F {
        assert_eq!(read_one(sock).0, 0x7E, "{q}: PULL after a failure is IGNORED");
        return Err(reset_after(sock, &f));
    }
    assert_eq!(tag, 0x70, "{q}: {f:?}");
    let mut rows = Vec::new();
    loop {
        let (tag, f) = read_one(sock);
        match tag {
            0x71 => rows.push(match f.into_iter().next() {
                Some(Value::List(l)) => l.to_vec(),
                other => panic!("{other:?}"),
            }),
            0x70 => return Ok(rows),
            0x7F => return Err(reset_after(sock, &f)),
            other => panic!("unexpected 0x{other:02X} pulling {q}"),
        }
    }
}

/// Send `message`, whose one reply is its summary (BEGIN, COMMIT): `Ok`, or
/// the FAILURE as `code: message`, the session RESET after it.
fn summary(sock: &mut Stream, message: Vec<u8>) -> Result<(), String> {
    sock.write_all(&message).expect("send");
    let (tag, f) = read_one(sock);
    match tag {
        0x70 => Ok(()),
        0x7F => Err(reset_after(sock, &f)),
        other => panic!("unexpected 0x{other:02X}: {f:?}"),
    }
}

/// FAILURE `f` as `code: message`, once the session is RESET.
fn reset_after(sock: &mut Stream, f: &[Value]) -> String {
    let field = |k: &str| match f.first() {
        Some(Value::Map(m)) => match m.get(k) {
            Some(Value::Str(v)) => v.clone(),
            other => format!("{other:?}"),
        },
        other => format!("{other:?}"),
    };
    let said = format!("{}: {}", field("code"), field("message"));
    sock.write_all(&msg(0x0F, vec![])).expect("reset");
    assert_eq!(read_one(sock).0, 0x70, "RESET after {said}");
    said
}

/// BEGIN, `q`, COMMIT.
fn in_transaction(sock: &mut Stream, q: &str) -> Result<(), String> {
    summary(sock, msg(0x11, vec![map(&[])]))?;
    run(sock, q)?;
    summary(sock, msg(0x12, vec![]))
}

/// The code a driver retries the work on, in a new transaction.
fn retryable(said: &str) -> bool {
    said.starts_with("Neo.TransientError.")
}

/// Every file under `dir`, recursively.
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(files(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// The files under `dirs` whose bytes contain `needle`.
fn holding(dirs: &[PathBuf], needle: &str) -> Vec<PathBuf> {
    dirs.iter()
        .flat_map(|d| files(d))
        .filter(|p| {
            std::fs::read(p).is_ok_and(|b| b.windows(needle.len()).any(|w| w == needle.as_bytes()))
        })
        .collect()
}

const SALARY: &str = "salarymarker_k2v8";

#[test]
fn an_encrypted_column_survives_a_restart_encrypted_and_granted_as_it_was() {
    let d = Scratch::new("columns");
    let config = d.config(
        "",
        &[
            ("tad", "[7]", "[\"tenant_admin:7\"]"),
            ("alice", "[7]", "[]"),
            ("dan", "[7]", "[]"),
        ],
        "",
    );
    let srv = Server::start(&config, &d.data());
    let mut tad = session(srv.addr, "tad");
    for q in [
        "CREATE ROLE staff FOR REALM 7",
        "GRANT READ ON REALM 7 TO staff",
        "GRANT WRITE ON REALM 7 TO staff",
        "CREATE ROLE payroll FOR REALM 7",
        "GRANT ROLE staff TO USER 'alice'",
        "GRANT ROLE staff TO USER 'dan'",
        "GRANT ROLE payroll TO USER 'alice'",
        "CREATE COLUMN KEY hr ON GRAPH 7/1",
        "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr",
        "ALTER PROPERTY badge ON GRAPH 7/1 ENCRYPT WITH KEY hr MODE SEARCHABLE",
        "GRANT DECRYPT ON GRAPH 7/1 PROPERTIES salary TO payroll",
        "GRANT SEARCH ON GRAPH 7/1 PROPERTIES badge TO staff",
    ] {
        ok(&mut tad, q);
    }
    let mut dan = session(srv.addr, "dan");
    ok(&mut dan, &format!("CREATE (:P {{name: 'ann', salary: '{SALARY}', badge: 'B-17'}})"));
    srv.kill();

    // After the restart the graph knows its columns before any statement:
    // written encrypted, read as granted, looked up as granted.
    let srv = Server::start(&config, &d.data());
    let mut dan = session(srv.addr, "dan");
    ok(&mut dan, "CREATE (:P {name: 'bob', salary: 'second', badge: 'B-18'})");
    let mut alice = session(srv.addr, "alice");
    assert_eq!(
        ok(&mut alice, "MATCH (n:P) RETURN n.name, n.salary ORDER BY n.name"),
        vec![vec![s("ann"), s(SALARY)], vec![s("bob"), s("second")]]
    );
    assert_eq!(ok(&mut dan, "MATCH (n:P {badge: 'B-18'}) RETURN n.name"), vec![vec![s("bob")]]);
    let (tag, f) = {
        let mut b = msg(0x10, vec![Pack::Value(s("MATCH (n:P) RETURN n.salary")), map(&[]), map(&[])]);
        b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
        dan.write_all(&b).expect("run");
        read_one(&mut dan)
    };
    assert_eq!(tag, 0x7F, "a member without DECRYPT is refused the column: {f:?}");
    srv.kill();

    let keys = PathBuf::from(format!("{}.keys", d.data().display()));
    assert!(holding(&[d.data(), keys], SALARY).is_empty(), "the value is in no file");
}

/// `ROTATE COLUMN KEY … RESEAL` in the shipped binary (remediation plan
/// NEW-7): asked by the tenant's administrator and approved by a key
/// administrator, it rewrites the column under a new generation and destroys
/// the old one. After a restart the key keeps that one generation — the boot
/// does not take the destroyed one for a drop it should finish — every value
/// opens, and none reaches a file in the clear.
#[test]
fn a_resealed_column_survives_a_restart_with_its_key_whole() {
    let d = Scratch::new("reseal");
    let config = d.config(
        "",
        &[
            ("tad", "[7]", "[\"tenant_admin:7\"]"),
            ("kate", "[]", "[\"key_admin\"]"),
            ("alice", "[7]", "[]"),
        ],
        "",
    );
    let srv = Server::start(&config, &d.data());
    let mut tad = session(srv.addr, "tad");
    for q in [
        "CREATE ROLE payroll FOR REALM 7",
        "GRANT READ ON REALM 7 TO payroll",
        "GRANT WRITE ON REALM 7 TO payroll",
        "GRANT DECRYPT ON GRAPH 7/1 PROPERTIES salary TO payroll",
        "GRANT ROLE payroll TO USER 'alice'",
        "CREATE COLUMN KEY hr ON GRAPH 7/1",
        "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr",
    ] {
        ok(&mut tad, q);
    }
    let mut alice = session(srv.addr, "alice");
    for i in 0..30 {
        ok(&mut alice, &format!("CREATE (:P {{name: 'p{i}', salary: '{SALARY}-{i}'}})"));
    }
    let asked = ok(&mut tad, "ROTATE COLUMN KEY hr ON GRAPH 7/1 RESEAL");
    let Value::Str(id) = asked[0][0].clone() else {
        panic!("a request: {asked:?}")
    };
    let mut kate = session(srv.addr, "kate");
    ok(&mut kate, &format!("APPROVE REQUEST '{id}'"));
    let listed = ok(&mut tad, "SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1");
    assert_eq!(
        (listed[0][4].clone(), listed[0][7].clone(), listed[0][8].clone()),
        (Value::Int(1), s("ACTIVE"), Value::Int(0)),
        "one generation, nothing left under the old one: {listed:?}"
    );
    srv.kill();

    let mut srv = Server::start(&config, &d.data());
    let mut alice = session(srv.addr, "alice");
    let salaries: Vec<Value> = ok(&mut alice, "MATCH (n:P) RETURN n.salary").into_iter().map(|r| r[0].clone()).collect();
    assert_eq!(salaries.len(), 30);
    assert!(
        salaries.iter().all(|v| matches!(v, Value::Str(s) if s.starts_with(SALARY))),
        "every value opens after the restart: {salaries:?}"
    );
    let mut tad = session(srv.addr, "tad");
    let listed = ok(&mut tad, "SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1");
    assert_eq!(
        (listed[0][4].clone(), listed[0][7].clone()),
        (Value::Int(1), s("ACTIVE")),
        "the key keeps its one generation: {listed:?}"
    );
    // What the boot said, the resumed work's lines included.
    let _ = srv.next_matching("drop of column key", Duration::from_secs(2));
    assert!(
        !srv.said.iter().any(|l| l.contains("drop of column key")),
        "the boot finished a drop nobody asked for: {:?}",
        srv.said
    );
    srv.kill();

    let keys = PathBuf::from(format!("{}.keys", d.data().display()));
    assert!(holding(&[d.data(), keys], SALARY).is_empty(), "no value is in a file in the clear");
}

/// The nodes the reseal race writes before the reseal: enough that the
/// reseal runs for many batches while the clients write.
const RESEALED: usize = 20_000;

/// One write a client had acknowledged: the node, its salary, when the
/// client sent it and when it heard back, and whether it was an explicit
/// transaction's.
struct Acked {
    name: String,
    salary: String,
    sent: Instant,
    heard: Instant,
    transaction: bool,
}

/// How a client writes salaries: on nodes it creates or on nodes there
/// already, each write in an autocommit statement or in an explicit
/// transaction.
#[derive(Clone, Copy, Debug)]
enum Writes {
    CreatesInAutocommit,
    SetsInAutocommit,
    SetsInTransactions,
    CreatesInTransactions,
}

/// Client `c`'s writes until `stop`, each retried after a conflict as a
/// driver retries it: what it had acknowledged, and how many it retried. A
/// client that sets salaries sets those of the nodes of parity `c % 2`
/// alone, so no two clients write one node.
fn write_salaries(addr: SocketAddr, c: usize, how: Writes, started: &AtomicUsize, stop: &AtomicBool) -> (Vec<Acked>, u64) {
    let mut sock = session(addr, "alice");
    let (mut acked, mut retried, mut i) = (Vec::new(), 0u64, 0usize);
    let transaction = matches!(how, Writes::SetsInTransactions | Writes::CreatesInTransactions);
    while !stop.load(Ordering::SeqCst) {
        let salary = format!("{SALARY}-w{c}-{i}");
        let (name, q) = match how {
            Writes::CreatesInAutocommit | Writes::CreatesInTransactions => {
                let name = format!("w{c}-{i}");
                let q = format!("CREATE (:P {{name: '{name}', salary: '{salary}'}})");
                (name, q)
            }
            Writes::SetsInAutocommit | Writes::SetsInTransactions => {
                // Spread over the whole column, as the reseal's batches are.
                let name = format!("p{}", c % 2 + 2 * (i * 7919 % (RESEALED / 2)));
                let q = format!("MATCH (n:P {{name: '{name}'}}) SET n.salary = '{salary}'");
                (name, q)
            }
        };
        let sent = Instant::now();
        let r = if transaction { in_transaction(&mut sock, &q) } else { run(&mut sock, &q).map(|_| ()) };
        match r {
            Ok(()) => {
                acked.push(Acked { name, salary, sent, heard: Instant::now(), transaction });
                if i == 0 {
                    started.fetch_add(1, Ordering::SeqCst);
                }
                i += 1;
            }
            Err(said) if retryable(&said) => retried += 1,
            Err(said) => panic!("client {c} ({how:?}): {q}: {said}"),
        }
    }
    (acked, retried)
}

/// Every node's name and salary, as a reader holding `DECRYPT` reads them.
/// Every node is created under a name of its own, and a client sends a
/// create it was refused again under the same name: a name read twice is a
/// create refused with an error a driver retries that committed all the same.
fn salaries(sock: &mut Stream) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for r in ok(sock, "MATCH (n:P) RETURN n.name, n.salary") {
        let Value::Str(n) = &r[0] else {
            panic!("a name: {:?}", r[0]);
        };
        assert!(out.insert(n.clone(), r[1].clone()).is_none(), "{n}: read twice, written once");
    }
    out
}

/// Tells the monitor and the clients to stop when it is dropped, a panic's
/// unwinding included.
struct Halt<'a> {
    watching: &'a AtomicBool,
    stop: &'a AtomicBool,
}

impl Drop for Halt<'_> {
    fn drop(&mut self) {
        self.watching.store(false, Ordering::SeqCst);
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// `ROTATE COLUMN KEY … RESEAL` racing several clients' writes over Bolt, on
/// several workers (remediation plan NEW-7): writes in autocommit statements
/// and in explicit transactions commit while the reseal runs, and none is
/// lost. A transaction open across the reseal's new generation, which wrote,
/// is refused at its commit with a conflict a driver retries, and its retry
/// commits. Every acknowledged value reads back after the reseal and after a
/// restart, under one generation with nothing left to reseal, and none is in
/// a file in the clear.
#[test]
fn a_reseal_loses_no_write_clients_make_over_bolt_on_several_workers() {
    let d = Scratch::new("reseal-race");
    let config = d.config(
        "",
        &[
            ("tad", "[7]", "[\"tenant_admin:7\"]"),
            ("kate", "[]", "[\"key_admin\"]"),
            ("alice", "[7]", "[]"),
        ],
        "",
    );
    let workers = ["--workers", "4"];
    let srv = Server::start_with(&config, &d.data(), &workers);
    let mut tad = session(srv.addr, "tad");
    for q in [
        "CREATE ROLE payroll FOR REALM 7",
        "GRANT READ ON REALM 7 TO payroll",
        "GRANT WRITE ON REALM 7 TO payroll",
        "GRANT SCHEMA ON REALM 7 TO payroll",
        "GRANT DECRYPT ON GRAPH 7/1 PROPERTIES salary TO payroll",
        "GRANT ROLE payroll TO USER 'alice'",
        "CREATE COLUMN KEY hr ON GRAPH 7/1",
        "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr",
    ] {
        ok(&mut tad, q);
    }
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "CREATE INDEX FOR (n:P) ON (n.name)");
    ok(
        &mut alice,
        &format!(
            "UNWIND range(0, {}) AS i CREATE (:P {{name: 'p' + toString(i), salary: '{SALARY}-' + toString(i)}})",
            RESEALED - 1
        ),
    );
    let mut expected: BTreeMap<String, String> = (0..RESEALED).map(|i| (format!("p{i}"), format!("{SALARY}-{i}"))).collect();
    let asked = ok(&mut tad, "ROTATE COLUMN KEY hr ON GRAPH 7/1 RESEAL");
    let Value::Str(id) = asked[0][0].clone() else {
        panic!("a request: {asked:?}")
    };
    // Open, and written, before the reseal's new generation starts: a node
    // of its own, which no batch of the reseal rewrites, so that nothing but
    // the move of the column's rules refuses it.
    let mut early = session(srv.addr, "alice");
    let early_write = format!("CREATE (:P {{name: 'early', salary: '{SALARY}-early'}})");
    summary(&mut early, msg(0x11, vec![map(&[])])).expect("BEGIN");
    run(&mut early, &early_write).expect("the write is buffered");

    let clients = [
        Writes::CreatesInAutocommit,
        Writes::SetsInAutocommit,
        Writes::SetsInTransactions,
        Writes::CreatesInTransactions,
    ];
    let (started, stop, watching) = (AtomicUsize::new(0), AtomicBool::new(false), AtomicBool::new(true));
    let addr = srv.addr;
    let (wrote, seen, approved, commit, retry) = std::thread::scope(|sc| {
        // The scope waits for the clients and the monitor before it raises a
        // panic of this thread's, and they run until they are told to stop:
        // a panic in here tells them as it unwinds, or the test would hang
        // rather than fail.
        let _halt = Halt { watching: &watching, stop: &stop };
        let writers: Vec<_> = clients
            .iter()
            .enumerate()
            .map(|(c, how)| {
                let (started, stop) = (&started, &stop);
                sc.spawn(move || write_salaries(addr, c, *how, started, stop))
            })
            .collect();
        // What SHOW ENCRYPTED PROPERTIES says meanwhile, and when it was
        // asked and answered.
        let monitor = sc.spawn(|| {
            let mut tad = session(addr, "tad");
            let mut seen = Vec::new();
            while watching.load(Ordering::SeqCst) {
                let asked = Instant::now();
                let Ok(rows) = run(&mut tad, "SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1") else {
                    break;
                };
                let resealing = rows.first().is_some_and(|r| r[7] == s("RESEALING") && r[4] == Value::Int(2));
                seen.push((asked, Instant::now(), resealing));
            }
            seen
        });
        let deadline = Instant::now() + Duration::from_secs(60);
        while started.load(Ordering::SeqCst) < clients.len() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let approved = (started.load(Ordering::SeqCst) == clients.len())
            .then(|| run(&mut session(addr, "kate"), &format!("APPROVE REQUEST '{id}'")));
        let commit = summary(&mut early, msg(0x12, vec![]));
        let retry = in_transaction(&mut early, &early_write);
        watching.store(false, Ordering::SeqCst);
        stop.store(true, Ordering::SeqCst);
        let wrote: Vec<_> = writers.into_iter().map(|w| w.join().expect("a client")).collect();
        (wrote, monitor.join().expect("the monitor"), approved, commit, retry)
    });
    let approved = approved
        .expect("every client wrote before the approval")
        .unwrap_or_else(|e| panic!("the reseal: {e}"));
    assert!(approved.iter().flatten().any(|v| *v == s("executed")), "the reseal ran: {approved:?}");
    let said = commit.expect_err("a transaction open across the reseal's new generation, which wrote, committed");
    assert!(
        said.starts_with("Neo.TransientError.Transaction.Outdated") && retryable(&said),
        "refused, but not as a conflict a driver retries: {said}"
    );
    retry.unwrap_or_else(|e| panic!("its retry: {e}"));
    expected.insert("early".into(), format!("{SALARY}-early"));

    // The control: writes of both kinds committed while the reseal ran —
    // acknowledged between two looks that each found it under way.
    let during = |a: &Acked| {
        seen.iter().any(|(_, heard, r)| *r && *heard <= a.sent) && seen.iter().any(|(asked, _, r)| *r && a.heard <= *asked)
    };
    let (mut autocommit, mut transactions, mut retried) = (0usize, 0usize, 0u64);
    for (acked, r) in &wrote {
        retried += r;
        for a in acked {
            if during(a) {
                *(if a.transaction { &mut transactions } else { &mut autocommit }) += 1;
            }
            expected.insert(a.name.clone(), a.salary.clone());
        }
    }
    assert!(
        autocommit > 0 && transactions > 0,
        "the control: writes committed while the reseal ran — {autocommit} in autocommit statements, {transactions} in \
         transactions, of {} acknowledged; {} of {} looks found the reseal under way",
        wrote.iter().map(|(a, _)| a.len()).sum::<usize>(),
        seen.iter().filter(|o| o.2).count(),
        seen.len()
    );

    let differs = |got: &BTreeMap<String, Value>| -> Vec<String> {
        let mut out: Vec<String> = expected
            .iter()
            .filter(|(n, v)| got.get(*n) != Some(&s(v)))
            .map(|(n, v)| format!("{n}: wrote {v}, read {:?}", got.get(n)))
            .collect();
        out.extend(got.keys().filter(|n| !expected.contains_key(*n)).map(|n| format!("{n}: read, never acknowledged")));
        out.truncate(20);
        out
    };
    let one_generation = |sock: &mut Stream| {
        let listed = ok(sock, "SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1");
        (listed[0][4].clone(), listed[0][7].clone(), listed[0][8].clone())
    };
    let mut alice = session(srv.addr, "alice");
    assert_eq!(differs(&salaries(&mut alice)), Vec::<String>::new(), "after the reseal ({retried} conflicts retried)");
    assert_eq!(
        one_generation(&mut tad),
        (Value::Int(1), s("ACTIVE"), Value::Int(0)),
        "one generation, nothing left under the old one"
    );
    srv.kill();

    let srv = Server::start_with(&config, &d.data(), &workers);
    let mut alice = session(srv.addr, "alice");
    assert_eq!(differs(&salaries(&mut alice)), Vec::<String>::new(), "after a restart");
    assert_eq!(
        one_generation(&mut session(srv.addr, "tad")),
        (Value::Int(1), s("ACTIVE"), Value::Int(0)),
        "the key keeps its one generation across a restart"
    );
    srv.kill();

    let keys = PathBuf::from(format!("{}.keys", d.data().display()));
    assert!(holding(&[d.data(), keys], SALARY).is_empty(), "no value is in a file in the clear");
}
