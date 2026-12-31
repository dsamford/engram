#![allow(clippy::disallowed_methods)]
//! A key holder with the right grants can always get cleartext out — and an
//! export never takes out more than its principal may read (the security
//! plan's NEW-11, "Export"; owner direction 2026-09-30).
//!
//! An export is a statement, run under the session's key view and column
//! grants, through the shipped binary here:
//!
//! - `engram.export.nodes` streams a label's nodes to the client, in the
//!   clear like any result: an encrypted property decrypted for a session
//!   holding DECRYPT on it, left out for one without;
//! - `engram.export.file` writes them to a file in the server's export
//!   directory, as JSON lines or a Parquet file (`{format: 'parquet'}`),
//!   needs the EXPORT grant on the graph, and is SEALED under the
//!   graph's key by default — opened only with the keys (`open-export`) —
//!   or, asked `{cleartext: true}`, written in the clear, refused by name
//!   when it names a property the session cannot decrypt;
//! - a sealed export opens under its graph's own key alone, so the drop of
//!   its namespace or the shred of its realm takes it too;
//! - every export is on the audit trail as a data access, naming where the
//!   rows went and the encrypted properties that left decrypted.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_server::config::SecurityConfig;
use engram_test_tls::{Stream, pki};

/// The salary every person is planted with: found in a file only where it
/// left decrypted.
const SALARY: &str = "salarymark_7Qx2";

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let root = std::env::temp_dir().join(format!("engram-export-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["data", "secrets", "conf", "audit", "beacons", "trail"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Scratch(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn verifier(&self, who: &str) -> String {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
        let p = self.p("secrets").join(format!("{who}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write");
        format!("'file:{}'", p.display())
    }
    /// The configuration: keys and an audit trail of its own, realm 7
    /// served, `export` — the `[export]` table, or nothing. Kate and Omar are
    /// the two key administrators a shred or a namespace's drop waits for.
    /// The server serves TLS, as a deployment does, and grants are made over
    /// it with `admin_step_up` off.
    fn config(&self, export: &str) -> PathBuf {
        let lit = |p: PathBuf| format!("'{}'", p.display());
        let mut text = format!(
            "[auth]\nadmin_step_up = false\n\n{}\n\
             [keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n\n\
             [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
             {export}\n\n[[namespace]]\nrealm = 7\nnamespace = 1\n",
            pki().tls_section(),
            lit(self.p("conf/keystore")),
            lit(self.p("conf/unlock")),
            lit(self.p("audit")),
            lit(self.p("beacons/beacons")),
            lit(self.p("trail/audit.jsonl")),
        );
        for (who, realms, roles) in [
            ("tad", "[7]", "[\"tenant_admin:7\"]"),
            ("alice", "[7]", "[]"),
            ("dan", "[7]", "[]"),
            ("carol", "[7]", "[]"),
            ("sid", "[7]", "[]"),
            ("kate", "[]", "[\"key_admin\"]"),
            ("omar", "[]", "[\"key_admin\"]"),
        ] {
            text.push_str(&format!(
                "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = {realms}\nroles = {roles}\n",
                self.verifier(who)
            ));
        }
        let p = self.p("conf/engram.toml");
        std::fs::write(&p, text).expect("write");
        p
    }
    fn exports(&self) -> String {
        format!("[export]\ndir = '{}'\n", self.p("exports").display())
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
        let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .arg("127.0.0.1:0")
            .arg("--data-dir")
            .arg(data)
            .arg("--config")
            .arg(config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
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
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match s.lines.recv_timeout(left) {
                Ok(l) => {
                    s.said.push(l.clone());
                    if let Some(a) = l.split("listening on bolt+s://").nth(1) {
                        s.addr = a.trim().parse().expect("the listening address");
                        return s;
                    }
                }
                Err(_) => {
                    let _ = s.child.kill();
                    panic!("the server never listened:\n{}", s.said.join("\n"));
                }
            }
        }
    }

    /// What it has said so far.
    fn said(&mut self) -> String {
        while let Ok(l) = self.lines.try_recv() {
            self.said.push(l);
        }
        self.said.join("\n")
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ─── Wire ───────────────────────────────────────────────────────────────────

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00,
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

fn session(addr: SocketAddr, who: &str) -> Stream {
    session_on(addr, who, &[])
}

/// A session of `who` on namespace `ns` of realm 7.
fn session_in(addr: SocketAddr, who: &str, ns: i64) -> Stream {
    session_on(addr, who, &[("realm", Value::Int(7)), ("namespace", Value::Int(ns))])
}

/// A session of `who`, its HELLO carrying `hello`.
fn session_on(addr: SocketAddr, who: &str, hello: &[(&str, Value)]) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(hello)])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70);
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    let (tag, f) = read_one(&mut sock);
    assert_eq!(tag, 0x70, "{who} logs on: {f:?}");
    sock
}

/// RUN + PULL: the records, or the failure's `(code, message)` — the
/// session reset after it.
fn run(sock: &mut Stream, q: &str) -> Result<Vec<Vec<Value>>, (String, String)> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_one(sock);
    let failure = |f: &[Value]| match f.first() {
        Some(Value::Map(m)) => {
            let t = |k: &str| match m.get(k) {
                Some(Value::Str(x)) => x.clone(),
                _ => String::new(),
            };
            (t("code"), t("message"))
        }
        _ => (String::new(), String::new()),
    };
    if tag != 0x70 {
        let e = failure(&f);
        // The PULL's IGNORED, then a RESET.
        let _ = read_one(sock);
        sock.write_all(&msg(0x0F, vec![])).expect("reset");
        assert_eq!(read_one(sock).0, 0x70, "RESET");
        return Err(e);
    }
    let mut rows = Vec::new();
    loop {
        let (tag, f) = read_one(sock);
        match tag {
            0x71 => rows.push(match f.into_iter().next() {
                Some(Value::List(l)) => l.to_vec(),
                other => panic!("{other:?}"),
            }),
            0x70 => return Ok(rows),
            _ => return Err(failure(&f)),
        }
    }
}

fn ok(sock: &mut Stream, q: &str) -> Vec<Vec<Value>> {
    run(sock, q).unwrap_or_else(|(c, m)| panic!("{q}: {c}: {m}"))
}

fn refused(sock: &mut Stream, q: &str, named: &[&str]) -> String {
    match run(sock, q) {
        Ok(rows) => panic!("{q} was answered: {rows:?}"),
        Err((code, m)) => {
            for n in named {
                assert!(m.contains(n), "{q}: the refusal ({code}) names {n}: {m}");
            }
            m
        }
    }
}

/// Tad sets realm 7 up: `salary` encrypted; alice holds READ, DECRYPT on
/// salary and EXPORT; dan READ, WRITE and EXPORT; carol READ and DECRYPT on
/// salary, no EXPORT. Dan plants two people.
fn set_up(addr: SocketAddr) {
    let mut tad = session(addr, "tad");
    for q in [
        "CREATE ROLE staff FOR REALM 7",
        "GRANT READ ON REALM 7 TO staff",
        "GRANT WRITE ON REALM 7 TO staff",
        "GRANT EXPORT ON GRAPH 7/1 TO staff",
        "CREATE ROLE payroll FOR REALM 7",
        "GRANT READ ON REALM 7 TO payroll",
        "CREATE ROLE exporters FOR REALM 7",
        "GRANT EXPORT ON REALM 7 TO exporters",
        "GRANT ROLE staff TO USER 'dan'",
        "GRANT ROLE payroll TO USER 'alice'",
        "GRANT ROLE exporters TO USER 'alice'",
        "GRANT ROLE payroll TO USER 'carol'",
        "CREATE COLUMN KEY hr ON GRAPH 7/1",
        "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr",
        "GRANT DECRYPT ON GRAPH 7/1 PROPERTIES salary TO payroll",
    ] {
        ok(&mut tad, q);
    }
    let mut dan = session(addr, "dan");
    ok(
        &mut dan,
        &format!("CREATE (:P {{name: 'ann', salary: '{SALARY}-ann'}}), (:P {{name: 'bob', salary: '{SALARY}-bob'}})"),
    );
}

/// The `(name, salary)` of each row's `properties` map, in order.
fn people(rows: &[Vec<Value>]) -> Vec<(String, Option<String>)> {
    rows.iter()
        .map(|r| match r.first() {
            Some(Value::Map(m)) => (
                match m.get("name") {
                    Some(Value::Str(n)) => n.clone(),
                    other => panic!("a name: {other:?}"),
                },
                match m.get("salary") {
                    Some(Value::Str(x)) => Some(x.clone()),
                    None => None,
                    other => panic!("a salary: {other:?}"),
                },
            ),
            other => panic!("a properties map: {other:?}"),
        })
        .collect()
}

/// Every file under `dir` whose bytes hold `needle`.
fn holding(dir: &Path, needle: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                todo.push(p);
            } else if std::fs::read(&p).is_ok_and(|b| b.windows(needle.len()).any(|w| w == needle.as_bytes())) {
                out.push(p);
            }
        }
    }
    out
}

fn keys(config: &Path) -> engram_server::config::KeySettings {
    SecurityConfig::load(config).expect("the configuration").keys.expect("[keys]")
}

#[test]
fn a_key_holder_exports_a_sealed_graph_in_cleartext_over_bolt() {
    let d = Scratch::new("bolt");
    let config = d.config("");
    let srv = Server::start(&config, &d.p("data"));
    set_up(srv.addr);
    let mut alice = session(srv.addr, "alice");
    let rows = ok(&mut alice, "CALL engram.export.nodes('P') YIELD properties RETURN properties ORDER BY properties.name");
    assert_eq!(
        people(&rows),
        vec![
            ("ann".to_string(), Some(format!("{SALARY}-ann"))),
            ("bob".to_string(), Some(format!("{SALARY}-bob")))
        ],
        "a key holder's export over Bolt is not the graph in the clear"
    );
    // Every column the call names, and the identity of each node.
    let rows = ok(
        &mut alice,
        "CALL engram.export.nodes('P', {properties: ['salary']}) YIELD id, elementId, labels, properties \
         RETURN elementId = 'n:' + toString(id), labels, keys(properties)",
    );
    assert_eq!(rows.len(), 2);
    for r in rows {
        assert_eq!(r[0], Value::Bool(true));
        assert_eq!(r[1], Value::List(vec![s("P")].into()));
        assert_eq!(r[2], Value::List(vec![s("salary")].into()));
    }
    drop(srv);
    // And the directory it came from held it sealed throughout.
    assert!(holding(&d.p("data"), SALARY).is_empty(), "the data directory holds the salary in the clear");
}

#[test]
fn an_export_never_contains_a_column_the_principal_cannot_decrypt() {
    let d = Scratch::new("withheld");
    let config = d.config(&d.exports());
    let srv = Server::start(&config, &d.p("data"));
    set_up(srv.addr);
    let mut dan = session(srv.addr, "dan");
    // To the client: the salary is left out, as `RETURN n` leaves it out.
    let rows = ok(&mut dan, "CALL engram.export.nodes('P') YIELD properties RETURN properties ORDER BY properties.name");
    assert_eq!(people(&rows), vec![("ann".to_string(), None), ("bob".to_string(), None)]);
    let rows = ok(&mut dan, "CALL engram.export.nodes('P', {properties: ['name', 'salary']}) YIELD properties RETURN properties");
    assert!(people(&rows).iter().all(|(_, salary)| salary.is_none()), "{rows:?}");
    // To a file: sealed, and it holds no salary, opened or not.
    let rows = ok(
        &mut dan,
        "CALL engram.export.file('P', 'staff.sealed') YIELD rows, sealed, decrypted, withheld \
         RETURN rows, sealed, decrypted, withheld",
    );
    assert_eq!(rows, vec![vec![Value::Int(2), Value::Bool(true), Value::List(vec![].into()), Value::List(vec![s("salary")].into())]]);
    let opened = engram_server::export::open_sealed_export(&d.p("exports/7/1/staff.sealed"), &keys(&config)).expect("opens");
    assert_eq!(opened.nodes.len(), 2);
    assert!(opened.nodes.iter().all(|n| !n.contains(SALARY)), "{:?}", opened.nodes);
    // In the clear, every property it CAN read; one it names and cannot is
    // refused by name, and nothing is written.
    ok(&mut dan, "CALL engram.export.file('P', 'staff.jsonl', {cleartext: true}) YIELD rows RETURN rows");
    let text = std::fs::read_to_string(d.p("exports/7/1/staff.jsonl")).expect("the cleartext export");
    assert!(text.contains("\"ann\"") && !text.contains(SALARY), "{text}");
    refused(
        &mut dan,
        "CALL engram.export.file('P', 'named.jsonl', {cleartext: true, properties: ['name', 'salary']}) YIELD rows RETURN rows",
        &["DECRYPT", "`salary`"],
    );
    assert!(!d.p("exports/7/1/named.jsonl").exists(), "a refused export left a file");
    drop(srv);
    assert!(holding(&d.p("exports"), SALARY).is_empty(), "an export holds a salary its principal could not read");
}

#[test]
fn a_cleartext_file_export_needs_the_export_grant_and_decrypt() {
    let d = Scratch::new("grant");
    let config = d.config(&d.exports());
    let srv = Server::start(&config, &d.p("data"));
    set_up(srv.addr);
    // Carol may decrypt, and holds no EXPORT: no file, either form.
    let mut carol = session(srv.addr, "carol");
    for q in [
        "CALL engram.export.file('P', 'carol.jsonl', {cleartext: true}) YIELD rows RETURN rows",
        "CALL engram.export.file('P', 'carol.sealed') YIELD rows RETURN rows",
    ] {
        refused(&mut carol, q, &["EXPORT"]);
    }
    // Her stream to the client is a read.
    assert_eq!(ok(&mut carol, "CALL engram.export.nodes('P') YIELD id RETURN count(id)"), vec![vec![Value::Int(2)]]);
    // Alice holds both: her cleartext file holds the salary, decrypted.
    let mut alice = session(srv.addr, "alice");
    let rows = ok(
        &mut alice,
        "CALL engram.export.file('P', 'payroll.jsonl', {cleartext: true, properties: ['name', 'salary']}) \
         YIELD rows, sealed, keyId, decrypted RETURN rows, sealed, keyId, decrypted",
    );
    assert_eq!(rows, vec![vec![Value::Int(2), Value::Bool(false), Value::Null, Value::List(vec![s("salary")].into())]]);
    let text = std::fs::read_to_string(d.p("exports/7/1/payroll.jsonl")).expect("the cleartext export");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "a header, two nodes and the end: {text}");
    assert!(lines[0].contains("\"engramExport\"") && lines[3].contains("\"rows\":2"), "{text}");
    assert!(text.contains(&format!("{SALARY}-ann")) && text.contains(&format!("{SALARY}-bob")), "{text}");
    // A name that is a path, or a file already there, is refused.
    refused(&mut alice, "CALL engram.export.file('P', '../escape.jsonl', {cleartext: true}) YIELD rows RETURN rows", &["export file name"]);
    refused(&mut alice, "CALL engram.export.file('P', 'payroll.jsonl', {cleartext: true}) YIELD rows RETURN rows", &["payroll.jsonl"]);
    assert!(!d.p("escape.jsonl").exists());
    // Nor a device's name, which on Windows opens the device.
    refused(&mut alice, "CALL engram.export.file('P', 'CON.jsonl', {cleartext: true}) YIELD rows RETURN rows", &["export file name"]);
}

#[test]
fn a_sealed_file_export_opens_only_with_its_keys() {
    let d = Scratch::new("sealed");
    let config = d.config(&d.exports());
    let srv = Server::start(&config, &d.p("data"));
    set_up(srv.addr);
    let mut alice = session(srv.addr, "alice");
    let rows = ok(&mut alice, "CALL engram.export.file('P', 'payroll.sealed') YIELD sealed, keyId RETURN sealed, keyId");
    assert_eq!(rows[0][0], Value::Bool(true));
    let Value::Str(key) = &rows[0][1] else { panic!("a key id: {rows:?}") };
    assert!(key.contains("realm 7") && key.contains("namespace 1") && key.contains("generation"), "{key}");
    let path = d.p("exports/7/1/payroll.sealed");
    assert!(holding(&d.p("exports"), SALARY).is_empty(), "a sealed export holds the salary in the clear");
    // The key holder opens it: every node, the salary decrypted.
    let opened = engram_server::export::open_sealed_export(&path, &keys(&config)).expect("it opens with its keys");
    assert_eq!(opened.nodes.len(), 2);
    assert!(opened.nodes.iter().any(|n| n.contains(&format!("{SALARY}-ann"))), "{:?}", opened.nodes);
    assert!(opened.header.contains("\"label\":\"P\""), "{}", opened.header);
    // And from the command line, on the record: it decrypts the file, so the
    // audit trail takes its act before a line is printed — and the trail has
    // one writer, so beside the server serving these keys it is refused.
    let open_export = || {
        Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .args(["open-export"])
            .arg(&path)
            .arg("--config")
            .arg(&config)
            .output()
            .expect("open-export")
    };
    let out = open_export();
    assert!(!out.status.success(), "open-export ran beside the server whose trail it records on");
    assert!(out.stdout.is_empty(), "a refused open-export printed the export");
    assert!(String::from_utf8_lossy(&out.stderr).contains("stop the server"), "{}", String::from_utf8_lossy(&out.stderr));
    drop(srv);
    let out = open_export();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let printed = String::from_utf8_lossy(&out.stdout);
    assert_eq!(printed.lines().count(), 4, "{printed}");
    assert!(printed.contains(&format!("{SALARY}-bob")), "{printed}");
    let ring = engram_server::audit::open_ring(&keys(&config), None).expect("the keystore opens");
    let cipher = engram_audit::KeyRingCipher::existing(ring).expect("the audit key is in it");
    let (_, entries, _) = engram_log::Wal::open_anchored(&d.p("audit").join("audit.wal")).expect("read the chain");
    let opened_on_the_record: Vec<engram_audit::ExportAccess> = entries
        .iter()
        .filter_map(|e| match engram_audit::open_entry(&cipher, e).expect("a record opens").event {
            engram_audit::AuditEvent::Export(x) if x.to.contains("open-export") => Some(*x),
            _ => None,
        })
        .collect();
    assert_eq!(opened_on_the_record.len(), 1, "open-export's decryption is not on the audit record: {opened_on_the_record:?}");
    let x = &opened_on_the_record[0];
    assert_eq!((x.graph.0.as_str(), x.label.0.as_str(), x.rows), ("7/1", "P", 2), "{x:?}");
    assert_eq!(x.decrypted, vec![engram_audit::SchemaName("7/1/salary".into())], "{x:?}");
    assert!(x.to.contains("payroll.sealed") && x.to.contains("generation"), "{x:?}");

    // Changed, cut short, or opened under other keys: refused.
    let bytes = std::fs::read(&path).expect("read");
    let changed = d.p("exports/7/1/changed.sealed");
    let mut b = bytes.clone();
    let at = b.len() - 40;
    b[at] ^= 0x40;
    std::fs::write(&changed, &b).expect("write");
    let e = engram_server::export::open_sealed_export(&changed, &keys(&config)).expect_err("a changed export opened");
    assert!(e.contains("does not open"), "{e}");
    let cut = d.p("exports/7/1/cut.sealed");
    let mut at = 36usize;
    let mut ends = Vec::new();
    while at < bytes.len() {
        let len = u32::from_be_bytes(bytes[at..at + 4].try_into().expect("4")) as usize;
        at += 4 + len;
        ends.push(at);
    }
    std::fs::write(&cut, &bytes[..ends[ends.len() - 2]]).expect("write");
    let e = engram_server::export::open_sealed_export(&cut, &keys(&config)).expect_err("a cut-short export opened");
    assert!(e.contains("no end record"), "{e}");
    let other = Scratch::new("sealed-other");
    let other_config = other.config("");
    drop(engram_server::at_rest::prepare(&SecurityConfig::load(&other_config).expect("loads"), &other.p("data")).expect("other keys"));
    let e = engram_server::export::open_sealed_export(&path, &keys(&other_config)).expect_err("other keys opened it");
    assert!(e.contains("the export's key (realm 7"), "{e}");
}

/// A configuration that keeps no audit trail records nothing, and so holds
/// nothing a server holds: `open-export` under it reads the key table
/// without the table's lock, beside the server serving those keys, and
/// opens the export there — where the same opening under the server's own
/// configuration, which records it, is refused until the server stops. And
/// nothing of it is on the server's trail.
#[test]
fn an_export_opened_with_no_audit_trail_reads_the_keys_beside_a_running_server() {
    let d = Scratch::new("untrailed");
    let config = d.config(&d.exports());
    let srv = Server::start(&config, &d.p("data"));
    set_up(srv.addr);
    let mut alice = session(srv.addr, "alice");
    let rows = ok(&mut alice, "CALL engram.export.file('P', 'payroll.sealed') YIELD sealed RETURN sealed");
    assert_eq!(rows[0][0], Value::Bool(true));
    let path = d.p("exports/7/1/payroll.sealed");
    // The server's keys, with no trail.
    let text = std::fs::read_to_string(&config).expect("read the configuration");
    assert_eq!(text.matches("[audit]\n").count(), 1, "the premise: one [audit] table: {text}");
    let untrailed = d.p("conf/untrailed.toml");
    std::fs::write(&untrailed, text.replace("[audit]\n", "[audit]\nenabled = false\n")).expect("write");
    let open_export = |config: &Path| {
        Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .args(["open-export"])
            .arg(&path)
            .arg("--config")
            .arg(config)
            .output()
            .expect("open-export")
    };

    let out = open_export(&untrailed);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "open-export with no trail was refused beside the server: {said}");
    let printed = String::from_utf8_lossy(&out.stdout);
    assert_eq!(printed.lines().count(), 4, "its header, two people and its end: {printed}");
    assert!(printed.contains(&format!("{SALARY}-bob")), "the salary is opened: {printed}");
    // The control: recorded, the opening holds the key table, which the
    // server holds.
    let out = open_export(&config);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "open-export on the record ran beside the server whose trail it records on");
    assert!(said.contains("stop the server"), "{said}");

    drop(alice);
    drop(srv);
    assert!(openings(&d, &config).is_empty(), "an opening with no trail is on the server's trail");
}

/// The columns of the Parquet file at `path`, and the `(name, salary)` of
/// each of its rows, in order — as a Parquet reader takes the file.
fn parquet_people(path: &Path) -> (Vec<String>, Vec<(String, Option<String>)>) {
    use arrow_array::Array;
    use arrow_array::cast::AsArray;
    let file = std::fs::File::open(path).expect("the Parquet file");
    let batches: Vec<arrow_array::RecordBatch> = parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder::try_new(file)
        .unwrap_or_else(|e| panic!("{} is not a Parquet file: {e}", path.display()))
        .build()
        .expect("a reader")
        .map(|b| b.expect("a batch"))
        .collect();
    let columns: Vec<String> = batches[0].schema().fields().iter().map(|f| f.name().clone()).collect();
    let mut people = Vec::new();
    for b in &batches {
        let text = |name: &str, i: usize| {
            b.schema().index_of(name).ok().map(|c| b.column(c).as_string::<i32>()).filter(|a| !a.is_null(i)).map(|a| a.value(i).to_string())
        };
        for i in 0..b.num_rows() {
            people.push((text("name", i).expect("a name"), text("salary", i)));
        }
    }
    (columns, people)
}

/// Whether `bytes` hold `needle` anywhere.
fn holds(bytes: &[u8], needle: &[u8]) -> bool {
    bytes.windows(needle.len()).any(|w| w == needle)
}

/// A Parquet file export (`{format: 'parquet'}`, for a data-science tool) is
/// sealed by default as a JSON lines one is: under the graph's own key, in
/// records bound to the file's id, their place and their kind, so nothing of
/// it — not the Parquet file's own marks, not a salary — is in the clear. A
/// key holder opens it with the keys, on the record, into a Parquet file a
/// reader takes whole, the salary decrypted; under other keys, changed or
/// cut short it opens nothing. In the clear (`{cleartext: true}`) it is a
/// Parquet file as it is, refused by name when it names a property the
/// session cannot decrypt.
#[test]
fn a_parquet_file_export_is_sealed_under_its_graphs_key_and_opens_only_with_it() {
    let d = Scratch::new("parquet");
    let config = d.config(&d.exports());
    let srv = Server::start(&config, &d.p("data"));
    set_up(srv.addr);
    let mut alice = session(srv.addr, "alice");
    let rows = ok(
        &mut alice,
        "CALL engram.export.file('P', 'payroll.sealed', {format: 'parquet'}) \
         YIELD rows, sealed, keyId, decrypted RETURN rows, sealed, keyId, decrypted",
    );
    let [Value::Int(2), Value::Bool(true), Value::Str(key), Value::List(decrypted)] = &rows[0][..] else {
        panic!("two nodes, sealed, under a key, the salary decrypted: {rows:?}")
    };
    assert!(key.contains("realm 7") && key.contains("namespace 1") && key.contains("generation"), "{key}");
    assert_eq!(decrypted.to_vec(), vec![s("salary")]);
    let sealed = d.p("exports/7/1/payroll.sealed");
    let bytes = std::fs::read(&sealed).expect("the sealed export");
    assert!(bytes.starts_with(b"ENGREXP1"), "a sealed Parquet export is not framed as a sealed export is");
    assert!(!holds(&bytes, b"PAR1"), "a sealed Parquet export holds the Parquet file's marks in the clear");
    assert!(holding(&d.p("exports"), SALARY).is_empty(), "a sealed Parquet export holds the salary in the clear");
    // Dan holds no DECRYPT on the salary: his export leaves it out, as it
    // leaves it out of `RETURN n`.
    let mut dan = session(srv.addr, "dan");
    ok(
        &mut dan,
        "CALL engram.export.file('P', 'staff.sealed', {format: 'parquet', properties: ['name', 'salary']}) \
         YIELD rows RETURN rows",
    );
    // In the clear: a Parquet file, as any reader takes it, the salary
    // decrypted for the key holder — and refused by name to dan, who names a
    // property he cannot decrypt, with nothing written.
    let rows = ok(
        &mut alice,
        "CALL engram.export.file('P', 'payroll.parquet', {format: 'parquet', cleartext: true, properties: ['name', 'salary']}) \
         YIELD rows, sealed, keyId RETURN rows, sealed, keyId",
    );
    assert_eq!(rows, vec![vec![Value::Int(2), Value::Bool(false), Value::Null]]);
    let (columns, people) = parquet_people(&d.p("exports/7/1/payroll.parquet"));
    assert_eq!(columns, ["id", "element_id", "labels", "name", "salary"]);
    assert_eq!(
        people,
        vec![("ann".to_string(), Some(format!("{SALARY}-ann"))), ("bob".to_string(), Some(format!("{SALARY}-bob")))]
    );
    refused(
        &mut dan,
        "CALL engram.export.file('P', 'named.parquet', {format: 'parquet', cleartext: true, properties: ['name', 'salary']}) \
         YIELD rows RETURN rows",
        &["DECRYPT", "`salary`"],
    );
    assert!(!d.p("exports/7/1/named.parquet").exists(), "a refused export left a file");
    // A format it does not write is refused by name.
    refused(
        &mut alice,
        "CALL engram.export.file('P', 'p.csv', {format: 'csv'}) YIELD rows RETURN rows",
        &["format", "jsonl", "parquet"],
    );
    assert!(!d.p("exports/7/1/p.csv").exists(), "a refused export left a file");

    // Under other keys, changed, or cut short: refused.
    let other = Scratch::new("parquet-other");
    let other_config = other.config("");
    drop(engram_server::at_rest::prepare(&SecurityConfig::load(&other_config).expect("loads"), &other.p("data")).expect("other keys"));
    let e = engram_server::export::open_sealed_export(&sealed, &keys(&other_config)).expect_err("other keys opened it");
    assert!(e.contains("the export's key (realm 7"), "{e}");
    // Where each record ends: the header, the Parquet file's parts, the end.
    let (mut at, mut ends) = (36usize, Vec::new());
    while at < bytes.len() {
        at += 4 + u32::from_be_bytes(bytes[at..at + 4].try_into().expect("4")) as usize;
        ends.push(at);
    }
    assert!(ends.len() >= 3, "a header, the Parquet file and an end: {ends:?}");
    let changed = d.p("exports/7/1/changed.sealed");
    let mut b = bytes.clone();
    // A byte of the Parquet file's first part.
    b[(ends[0] + ends[1]) / 2 + 2] ^= 0x40;
    std::fs::write(&changed, &b).expect("write");
    let e = engram_server::export::open_sealed_export(&changed, &keys(&config)).expect_err("a changed export opened");
    assert!(e.contains("does not open"), "{e}");
    let cut = d.p("exports/7/1/cut.sealed");
    std::fs::write(&cut, &bytes[..ends[ends.len() - 2]]).expect("write");
    let e = engram_server::export::open_sealed_export(&cut, &keys(&config)).expect_err("a cut-short export opened");
    assert!(e.contains("no end record"), "{e}");
    // A larger label's Parquet file is sealed in several parts: it opens
    // whole, every row, and with two of its parts swapped it opens nothing.
    ok(&mut dan, "UNWIND range(1, 20000) AS i CREATE (:Q {i: i * 7919, tag: 'q' + toString(i * 104729)})");
    ok(&mut alice, "CALL engram.export.file('Q', 'many.sealed', {format: 'parquet'}) YIELD rows RETURN rows");
    let many = d.p("exports/7/1/many.sealed");
    let opened = engram_server::export::open_sealed_export(&many, &keys(&config)).expect("it opens with its keys");
    assert_eq!(opened.rows, 20_000);
    assert!(opened.nodes.is_empty(), "a Parquet export opened as JSON lines");
    let whole = d.p("many.parquet");
    std::fs::write(&whole, &opened.parquet).expect("write");
    let rows: usize = parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder::try_new(std::fs::File::open(&whole).expect("open"))
        .expect("a Parquet file")
        .build()
        .expect("a reader")
        .map(|b| b.expect("a batch").num_rows())
        .sum();
    assert_eq!(rows, 20_000);
    let bytes = std::fs::read(&many).expect("read");
    let (mut at, mut records) = (36usize, Vec::new());
    while at < bytes.len() {
        let end = at + 4 + u32::from_be_bytes(bytes[at..at + 4].try_into().expect("4")) as usize;
        records.push(bytes[at..end].to_vec());
        at = end;
    }
    assert!(records.len() >= 4, "a header, two parts or more, and an end: {} records", records.len());
    records.swap(1, 2);
    let mut swapped = bytes[..36].to_vec();
    swapped.extend(records.concat());
    let swapped_path = d.p("exports/7/1/swapped.sealed");
    std::fs::write(&swapped_path, &swapped).expect("write");
    let e = engram_server::export::open_sealed_export(&swapped_path, &keys(&config)).expect_err("a reordered export opened");
    assert!(e.contains("does not open in its place"), "{e}");

    // The key holder opens it with `open-export`, on the record: a Parquet
    // file is binary, so it is written to the file `--out` names — never
    // printed, never over a file already there.
    drop(srv);
    let open_export = |file: &Path, out: Option<&Path>| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_engram-server"));
        c.arg("open-export").arg(file).arg("--config").arg(&config);
        if let Some(out) = out {
            c.arg("--out").arg(out);
        }
        c.output().expect("open-export")
    };
    let out = open_export(&sealed, None);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && out.stdout.is_empty(), "a Parquet export was printed: {said}");
    assert!(said.contains("--out"), "{said}");
    // The file it writes is its owner's alone: mode 0600 on Unix; on Windows
    // a file takes its directory's list, so one others could read is refused,
    // and nothing is left of it.
    #[cfg(windows)]
    {
        let shared = d.p("shared");
        std::fs::create_dir_all(&shared).expect("dir");
        open_to_others(&shared);
        let out = open_export(&sealed, Some(&shared.join("payroll.parquet")));
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "open-export wrote the graph's data where others may read it");
        assert!(said.contains("open to others"), "{said}");
        assert!(!shared.join("payroll.parquet").exists(), "a refused open-export left its file");
    }
    let mine = d.p("mine");
    engram_keystore::create_dir_owner_only(&mine).expect("an owner-only directory");
    let opened = mine.join("opened.parquet");
    let out = open_export(&sealed, Some(&opened));
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty(), "open-export --out printed the export as well");
    let (columns, people) = parquet_people(&opened);
    assert_eq!(columns, ["id", "element_id", "labels", "name", "salary"]);
    assert_eq!(
        people,
        vec![("ann".to_string(), Some(format!("{SALARY}-ann"))), ("bob".to_string(), Some(format!("{SALARY}-bob")))]
    );
    let before = std::fs::read(&opened).expect("read");
    let out = open_export(&sealed, Some(&opened));
    assert!(!out.status.success(), "open-export wrote over a file already there");
    assert_eq!(std::fs::read(&opened).expect("read"), before, "open-export changed a file already there");
    // Dan's export never held the salary: no column of it, nor a value.
    let staff = mine.join("staff.parquet");
    let out = open_export(&d.p("exports/7/1/staff.sealed"), Some(&staff));
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let (columns, people) = parquet_people(&staff);
    assert_eq!(columns, ["id", "element_id", "labels", "name"]);
    assert!(people.iter().all(|(_, salary)| salary.is_none()), "{people:?}");
    // Each opening is on the audit trail, naming the file it went to.
    let ring = engram_server::audit::open_ring(&keys(&config), None).expect("the keystore opens");
    let cipher = engram_audit::KeyRingCipher::existing(ring).expect("the audit key is in it");
    let (_, entries, _) = engram_log::Wal::open_anchored(&d.p("audit").join("audit.wal")).expect("read the chain");
    let openings: Vec<engram_audit::ExportAccess> = entries
        .iter()
        .filter_map(|e| match engram_audit::open_entry(&cipher, e).expect("a record opens").event {
            engram_audit::AuditEvent::Export(x) if x.to.contains("open-export") => Some(*x),
            _ => None,
        })
        .collect();
    assert_eq!(openings.len(), 2, "an opening refused before it wrote is on the record, or one written is not: {openings:#?}");
    assert!(openings.iter().all(|x| x.to.contains("mine")), "{openings:#?}");
    assert!(openings[0].to.contains("opened.parquet") && openings[0].to.contains("payroll.sealed"), "{:?}", openings[0]);
    assert_eq!(openings[0].decrypted, vec![engram_audit::SchemaName("7/1/salary".into())], "{:?}", openings[0]);
    assert_eq!((openings[0].rows, openings[1].rows), (2, 2), "{openings:#?}");
}

/// The openings of a sealed export `open-export` put on the audit trail of
/// the configuration `config`, in `d`.
fn openings(d: &Scratch, config: &Path) -> Vec<engram_audit::ExportAccess> {
    let ring = engram_server::audit::open_ring(&keys(config), None).expect("the keystore opens");
    let cipher = engram_audit::KeyRingCipher::existing(ring).expect("the audit key is in it");
    let (_, entries, _) = engram_log::Wal::open_anchored(&d.p("audit").join("audit.wal")).expect("read the chain");
    entries
        .iter()
        .filter_map(|e| match engram_audit::open_entry(&cipher, e).expect("a record opens").event {
            engram_audit::AuditEvent::Export(x) if x.to.contains("open-export") => Some(*x),
            _ => None,
        })
        .collect()
}

/// What `open-export` opens is the graph's data in the clear, and is never
/// written among the database's own files: an `--out` in the data directory
/// is refused by name, with nothing written and nothing recorded — given
/// `--data-dir`, and given only the `--config` whose keys serve the data, as
/// the documented invocation is, since the key table records the directories
/// those keys keep encrypted at rest. However the directory is named.
#[test]
fn an_opened_export_is_never_written_into_the_data_directory() {
    let d = Scratch::new("opened-data");
    // A data directory its owner's alone, as a server's is kept: what lands in
    // it is refused for being there, not for who else may read it.
    std::fs::remove_dir(d.p("data")).expect("the scratch data directory");
    engram_keystore::create_dir_owner_only(&d.p("data")).expect("an owner-only data directory");
    let config = d.config(&d.exports());
    let srv = Server::start(&config, &d.p("data"));
    set_up(srv.addr);
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "CALL engram.export.file('P', 'payroll.sealed', {format: 'parquet'}) YIELD rows RETURN rows");
    drop(srv);
    let sealed = d.p("exports/7/1/payroll.sealed");
    let open_export = |out: &Path, data_dir: bool| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_engram-server"));
        c.arg("open-export").arg(&sealed).arg("--config").arg(&config).arg("--out").arg(out);
        if data_dir {
            c.arg("--data-dir").arg(d.p("data"));
        }
        c.output().expect("open-export")
    };
    for (out, data_dir) in [
        (d.p("data/payroll.parquet"), false),
        (d.p("audit/../data/payroll.parquet"), false),
        (d.p("data/payroll.parquet"), true),
    ] {
        let run = open_export(&out, data_dir);
        let said = String::from_utf8_lossy(&run.stderr);
        assert!(!run.status.success(), "open-export --out {} wrote into the data directory: {said}", out.display());
        assert!(said.contains("data directory") && said.contains("--out"), "the refusal names it: {said}");
        assert!(run.stdout.is_empty(), "a refused open-export printed: {}", String::from_utf8_lossy(&run.stdout));
        assert!(!d.p("data/payroll.parquet").exists(), "a refused open-export left its file in the data directory");
    }
    assert!(holding(&d.p("data"), SALARY).is_empty(), "the data directory holds the salary in the clear");
    assert!(openings(&d, &config).is_empty(), "an opening refused before it wrote is on the record");
    // The control: outside it, the same opening is written, and recorded.
    let mine = d.p("mine");
    engram_keystore::create_dir_owner_only(&mine).expect("an owner-only directory");
    let run = open_export(&mine.join("payroll.parquet"), false);
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    assert_eq!(openings(&d, &config).len(), 1);
}

/// A Parquet export begins with an `id` and an `element_id` column of each
/// node's own, so a property of either name would be a second column of it:
/// a Parquet export of one is refused by name — every node of the label
/// carrying it, some of them, or the call naming it — with nothing written.
/// JSON lines keep it, and a Parquet export that leaves it out is written,
/// and loads.
#[test]
fn a_parquet_export_of_a_property_named_id_is_refused_by_name() {
    let d = Scratch::new("idprop");
    let config = d.config(&d.exports());
    let srv = Server::start(&config, &d.p("data"));
    set_up(srv.addr);
    let mut dan = session(srv.addr, "dan");
    ok(
        &mut dan,
        "CREATE (:Every {id: 1, name: 'a'}), (:Every {id: 2, name: 'b'}), (:Some {id: 1, name: 'c'}), \
         (:Some {name: 'd'}), (:Element {element_id: 'x', name: 'e'})",
    );
    let mut alice = session(srv.addr, "alice");
    for (label, name, options, prop) in [
        ("Every", "every.sealed", "{format: 'parquet'}", "`id`"),
        ("Every", "every.parquet", "{format: 'parquet', cleartext: true}", "`id`"),
        ("Some", "some.sealed", "{format: 'parquet'}", "`id`"),
        ("Element", "element.sealed", "{format: 'parquet'}", "`element_id`"),
        ("P", "named.parquet", "{format: 'parquet', cleartext: true, properties: ['name', 'id']}", "`id`"),
    ] {
        refused(
            &mut alice,
            &format!("CALL engram.export.file('{label}', '{name}', {options}) YIELD rows RETURN rows"),
            &[prop, "JSON lines"],
        );
        assert!(!d.p("exports/7/1").join(name).exists(), "a refused export left {name}");
    }
    ok(&mut alice, "CALL engram.export.file('Every', 'every.jsonl', {cleartext: true}) YIELD rows RETURN rows");
    let text = std::fs::read_to_string(d.p("exports/7/1/every.jsonl")).expect("the cleartext export");
    assert!(text.contains("\"properties\":{\"id\":1,") && text.contains("\"properties\":{\"id\":2,"), "{text}");
    ok(
        &mut alice,
        "CALL engram.export.file('Every', 'names.parquet', {format: 'parquet', cleartext: true, properties: ['name']}) \
         YIELD rows RETURN rows",
    );
    drop(srv);
    let file = d.p("exports/7/1/names.parquet");
    let (columns, people) = parquet_people(&file);
    assert_eq!(columns, ["id", "element_id", "labels", "name"]);
    assert_eq!(people, vec![("a".to_string(), None), ("b".to_string(), None)]);
    let loaded = engram_server::dataset::import(&d.p("loaded"), &file, "Every", true).expect("it loads");
    assert_eq!((loaded.rows, loaded.columns), (2, vec!["name".to_string()]));
}

/// An export file given up part way — a statement that panics while it is
/// written, unwinding past its writer — is removed, sealed or in the clear,
/// in either form: what the export directory keeps is only ever a finished
/// export, which its audit record follows. A finished one stays.
#[test]
fn an_export_file_given_up_by_a_panic_is_removed() {
    use engram_graph::export::{ExportFile, ExportFormat, ExportOf};
    let d = Scratch::new("unwound");
    let mut sec = SecurityConfig::load(&d.config(&d.exports())).expect("the configuration");
    sec.data_dir = Some(d.p("data"));
    let decision = engram_server::at_rest::prepare(&sec, &d.p("data")).expect("the keys");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("the clock").as_millis() as u64;
    decision.at_rest.as_ref().expect("sealed at rest").ring().provision(engram_key::Realm(7), now).expect("realm 7's key");
    let sink = engram_server::export::sink_for(Some(&sec), decision.at_rest.clone()).expect("the directory").expect("a sink");
    let file = |name: &'static str, cleartext: bool, format: ExportFormat| ExportFile {
        realm: engram_key::Realm(7),
        ns: engram_key::Namespace(1),
        label: "P",
        of: ExportOf::Nodes,
        name,
        cleartext,
        format,
        properties: &[],
        named: false,
        decrypted: &[],
        withheld: &[],
    };
    let ann = || std::collections::BTreeMap::from([("name".to_string(), s("ann"))]);
    for (name, cleartext, format) in [
        ("p.sealed", false, ExportFormat::JsonLines),
        ("p.parquet.sealed", false, ExportFormat::Parquet),
        ("p.jsonl", true, ExportFormat::JsonLines),
        ("p.parquet", true, ExportFormat::Parquet),
    ] {
        let path = d.p("exports/7/1").join(name);
        let mut created = false;
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut w = sink.create(&file(name, cleartext, format)).expect("created");
            w.node(1, vec!["P".to_string()], ann()).expect("a node");
            created = path.exists();
            panic!("a node could not be read");
        }));
        assert!(unwound.is_err());
        assert!(created, "{name} was not created");
        assert!(!path.exists(), "{name}, given up by a panic, was left in the export directory");
    }
    let mut w = sink.create(&file("done.parquet.sealed", false, ExportFormat::Parquet)).expect("created");
    w.node(1, vec!["P".to_string()], ann()).expect("a node");
    w.finish(1).expect("finished");
    assert!(d.p("exports/7/1/done.parquet.sealed").exists(), "a finished export was removed");
}

/// `what`, asked by one key administrator and approved by the other: a
/// shred and a namespace's drop each wait for a second.
fn approved(addr: SocketAddr, what: &str) {
    let mut kate = session(addr, "kate");
    let rows = ok(&mut kate, what);
    assert_eq!(rows[0][1], s("pending"), "{what}: one key administrator's word is a request: {rows:?}");
    let Value::Str(id) = rows[0][0].clone() else { panic!("{what}: a request id: {rows:?}") };
    let mut omar = session(addr, "omar");
    let done = ok(&mut omar, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(done[0][1], s("executed"), "{what}: {done:?}");
}

/// A sealed export is sealed under its graph's own key, the namespace's at
/// its realm's current generation, so the drop of the namespace or the shred
/// of the realm takes every sealed export of the graph with it: from then on
/// each is refused by name, the destroyed key named, and nothing in it is
/// printed — offline too. An export of a sibling namespace opens until its own
/// key goes, with the realm.
#[test]
fn a_sealed_export_opens_nothing_once_its_namespace_is_dropped_or_its_realm_shredded() {
    let d = Scratch::new("shredded");
    let config = d.config(&format!("{}\n[[namespace]]\nrealm = 7\nnamespace = 2\n", d.exports()));
    let srv = Server::start(&config, &d.p("data"));
    set_up(srv.addr);
    let mut dan = session_in(srv.addr, "dan", 2);
    ok(&mut dan, &format!("CREATE (:P {{name: 'cy', note: '{SALARY}-cy'}})"));
    let mut sibling = session(srv.addr, "alice");
    let mut dropped = session_in(srv.addr, "alice", 2);
    let key_of = |rows: Vec<Vec<Value>>| match &rows[0][..] {
        [Value::Bool(true), Value::Str(key)] => key.clone(),
        other => panic!("a sealed export and its key id: {other:?}"),
    };
    let one = key_of(ok(&mut sibling, "CALL engram.export.file('P', 'one.sealed') YIELD sealed, keyId RETURN sealed, keyId"));
    let two = key_of(ok(&mut dropped, "CALL engram.export.file('P', 'two.sealed') YIELD sealed, keyId RETURN sealed, keyId"));
    assert!(one.contains("namespace 1") && two.contains("namespace 2"), "{one}; {two}");
    let (one_path, two_path) = (d.p("exports/7/1/one.sealed"), d.p("exports/7/2/two.sealed"));
    // The control: both open with their keys.
    for (path, n) in [(&one_path, 2), (&two_path, 1)] {
        let opened = engram_server::export::open_sealed_export(path, &keys(&config)).expect("it opens with its keys");
        assert_eq!(opened.nodes.len(), n, "{}", path.display());
    }
    let refused_by_name = |path: &Path, ns: u32| {
        let e = engram_server::export::open_sealed_export(path, &keys(&config))
            .err()
            .unwrap_or_else(|| panic!("{} opened once its key was destroyed", path.display()));
        assert!(
            e.contains("the export's key") && e.contains("realm 7") && e.contains(&format!("namespace {ns}")),
            "the refusal names the destroyed key: {e}"
        );
        assert!(!e.contains(SALARY), "the refusal holds what the export does: {e}");
    };

    approved(srv.addr, "DROP NAMESPACE 2 FOR REALM 7");
    refused_by_name(&two_path, 2);
    let opened = engram_server::export::open_sealed_export(&one_path, &keys(&config)).expect("the sibling's export opens");
    assert!(opened.nodes.iter().any(|n| n.contains(&format!("{SALARY}-ann"))), "{:?}", opened.nodes);

    approved(srv.addr, "DESTROY KEYS FOR REALM 7");
    refused_by_name(&one_path, 1);
    refused_by_name(&two_path, 2);

    // Offline, on the command line, where a key holder opens one: refused,
    // with nothing printed.
    drop(srv);
    for (path, ns) in [(&one_path, 1), (&two_path, 2)] {
        let out = Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .args(["open-export"])
            .arg(path)
            .arg("--config")
            .arg(&config)
            .output()
            .expect("open-export");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "open-export opened {} once its key was destroyed", path.display());
        assert!(out.stdout.is_empty(), "a refused open-export printed: {}", String::from_utf8_lossy(&out.stdout));
        assert!(
            said.contains("the export's key") && said.contains(&format!("namespace {ns}")) && !said.contains(SALARY),
            "the refusal names the destroyed key, and nothing the export holds: {said}"
        );
    }
}

#[test]
fn every_export_is_on_the_audit_record_naming_what_left_decrypted() {
    let d = Scratch::new("audit");
    let config = d.config(&d.exports());
    let mut srv = Server::start(&config, &d.p("data"));
    set_up(srv.addr);
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "CALL engram.export.nodes('P') YIELD id RETURN count(id)");
    ok(&mut alice, "CALL engram.export.file('P', 'a.sealed') YIELD rows RETURN rows");
    ok(&mut alice, "CALL engram.export.file('P', 'a.jsonl', {cleartext: true}) YIELD rows RETURN rows");
    let mut dan = session(srv.addr, "dan");
    ok(&mut dan, "CALL engram.export.nodes('P') YIELD id RETURN count(id)");
    let trail = d.p("trail/audit.jsonl");
    let deadline = Instant::now() + Duration::from_secs(30);
    let exports = loop {
        let text = std::fs::read_to_string(&trail).unwrap_or_default();
        let exports: Vec<String> = text.lines().filter(|l| l.contains("\"event\":\"export\"")).map(str::to_string).collect();
        if exports.len() >= 4 {
            break exports;
        }
        assert!(Instant::now() < deadline, "four exports, and the trail holds {}:\n{text}\n{}", exports.len(), srv.said());
        std::thread::sleep(Duration::from_millis(100));
    };
    let has = |needle: &[&str]| exports.iter().any(|l| needle.iter().all(|n| l.contains(n)));
    assert!(has(&["\"to\":\"client\"", "\"decrypted\":[\"7/1/salary\"]", "\"rows\":2", "\"label\":\"P\""]), "{exports:#?}");
    assert!(has(&["sealed file", "a.sealed", "generation", "\"decrypted\":[\"7/1/salary\"]"]), "{exports:#?}");
    assert!(has(&["cleartext file", "a.jsonl", "\"decrypted\":[\"7/1/salary\"]"]), "{exports:#?}");
    assert!(has(&["\"to\":\"client\"", "\"decrypted\":[]"]), "dan's export decrypted nothing: {exports:#?}");
    assert!(exports.iter().all(|l| l.contains("\"class\":\"data_access\"")), "{exports:#?}");
}

/// The keys of each row's first value, a map.
fn keys_of(rows: &[Vec<Value>]) -> Vec<Vec<String>> {
    rows.iter()
        .map(|r| match r.first() {
            Some(Value::Map(m)) => m.keys().cloned().collect(),
            other => panic!("a properties map: {other:?}"),
        })
        .collect()
}

/// The export lines of the audit trail's JSON lines export holding every
/// one of `needles`, once at least `n` of them are there.
fn exports_on_the_trail(d: &Scratch, srv: &mut Server, needles: &[&str], n: usize) -> Vec<String> {
    let trail = d.p("trail/audit.jsonl");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let text = std::fs::read_to_string(&trail).unwrap_or_default();
        let found: Vec<String> = text
            .lines()
            .filter(|l| l.contains("\"event\":\"export\"") && needles.iter().all(|x| l.contains(x)))
            .map(str::to_string)
            .collect();
        if found.len() >= n {
            return found;
        }
        assert!(Instant::now() < deadline, "{n} exports holding {needles:?}, and the trail holds {}:\n{text}\n{}", found.len(), srv.said());
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A session held to a scope below the graph exports what its scope reads,
/// as `MATCH` reads it — not refused for being scoped. A node the scope
/// hides is not in the export, a property it denies is left out of every
/// node, and a label it denies is refused by name, to the client and to a
/// file. A cleartext file holds every property it names, or is not written:
/// one naming a property the scope denies is refused by name, and nothing is
/// left behind. A property the scope denies is not named as left decrypted,
/// or as withheld, by the export's result, file or record, though the
/// session holds DECRYPT on it. A scope that only denies a property is held
/// the same way.
#[test]
fn a_scoped_sessions_export_holds_only_what_its_scope_reads() {
    let d = Scratch::new("scoped");
    let config = d.config(&d.exports());
    let mut srv = Server::start(&config, &d.p("data"));
    set_up(srv.addr);
    let mut tad = session(srv.addr, "tad");
    for q in [
        "CREATE ROLE scoped FOR REALM 7",
        "GRANT READ ON GRAPH 7/1 NODES P TO scoped",
        "DENY READ ON GRAPH 7/1 NODES Secret TO scoped",
        "DENY READ ON GRAPH 7/1 PROPERTIES note TO scoped",
        "GRANT EXPORT ON GRAPH 7/1 TO scoped",
        "GRANT ROLE scoped TO USER 'sid'",
    ] {
        ok(&mut tad, q);
    }
    let mut dan = session(srv.addr, "dan");
    ok(
        &mut dan,
        "CREATE (:P {name: 'cy', note: 'notemark-cy'}), (:P:Secret {name: 'spy', note: 'notemark-spy'}), \
         (:Secret {name: 'vault', note: 'notemark-vault'})",
    );
    let mut sid = session(srv.addr, "sid");
    // What MATCH reads of the label, the export reads: the people the scope
    // shows, with no note and — for want of DECRYPT — no salary.
    let matched = ok(&mut sid, "MATCH (n:P) RETURN n.name AS name ORDER BY name");
    assert_eq!(matched, vec![vec![s("ann")], vec![s("bob")], vec![s("cy")]]);
    let rows = ok(&mut sid, "CALL engram.export.nodes('P') YIELD properties RETURN properties ORDER BY properties.name");
    assert_eq!(
        people(&rows),
        vec![("ann".to_string(), None), ("bob".to_string(), None), ("cy".to_string(), None)],
        "a scoped session's export is not what its MATCH reads"
    );
    assert_eq!(keys_of(&rows), vec![vec!["name".to_string()]; 3], "a property the scope denies left in the export");
    let rows = ok(&mut sid, "CALL engram.export.nodes('P', {properties: ['name', 'note']}) YIELD properties RETURN properties");
    assert_eq!(keys_of(&rows), vec![vec!["name".to_string()]; 3], "a property named and denied left in the export");
    // A label the scope hides is refused by name, to the client and to a
    // file, and no file is made.
    refused(&mut sid, "CALL engram.export.nodes('Secret') YIELD id RETURN id", &["`Secret`"]);
    refused(&mut sid, "CALL engram.export.file('Secret', 'secret.sealed') YIELD rows RETURN rows", &["`Secret`"]);
    assert!(!d.p("exports/7/1/secret.sealed").exists(), "a refused export left a file");
    // Sealed: the three people it reads, and nothing of the rest.
    let rows = ok(&mut sid, "CALL engram.export.file('P', 'scoped.sealed') YIELD rows RETURN rows");
    assert_eq!(rows, vec![vec![Value::Int(3)]]);
    let opened = engram_server::export::open_sealed_export(&d.p("exports/7/1/scoped.sealed"), &keys(&config)).expect("opens");
    assert_eq!(opened.nodes.len(), 3, "{:?}", opened.nodes);
    for n in &opened.nodes {
        assert!(!n.contains("notemark") && !n.contains("spy") && !n.contains(SALARY), "{n}");
    }
    // In the clear: every property it may read. One it names and may not is
    // refused by name, and nothing is written.
    ok(&mut sid, "CALL engram.export.file('P', 'scoped.jsonl', {cleartext: true}) YIELD rows RETURN rows");
    let text = std::fs::read_to_string(d.p("exports/7/1/scoped.jsonl")).expect("the cleartext export");
    assert_eq!(text.lines().count(), 5, "a header, three people and the end: {text}");
    assert!(text.contains("\"cy\"") && !text.contains("notemark") && !text.contains("spy"), "{text}");
    refused(
        &mut sid,
        "CALL engram.export.file('P', 'named.jsonl', {cleartext: true, properties: ['name', 'note']}) YIELD rows RETURN rows",
        &["`note`"],
    );
    assert!(!d.p("exports/7/1/named.jsonl").exists(), "a refused export left a file");
    // Held to the scope, not to DECRYPT alone: with DECRYPT on the salary
    // and the salary denied, the export holds no salary, and neither its
    // result, nor its file, nor its record names it as left decrypted — nor
    // as withheld, which would name to the session a property its scope
    // hides from it, as db.propertykeys does not.
    for q in [
        "GRANT DECRYPT ON GRAPH 7/1 PROPERTIES salary TO scoped",
        "DENY READ ON GRAPH 7/1 PROPERTIES salary TO scoped",
    ] {
        ok(&mut tad, q);
    }
    let mut sid = session(srv.addr, "sid");
    let rows = ok(
        &mut sid,
        "CALL engram.export.file('P', 'denied.sealed') YIELD rows, decrypted, withheld RETURN rows, decrypted, withheld",
    );
    let none = Value::List(Vec::<Value>::new().into());
    assert_eq!(
        rows,
        vec![vec![Value::Int(3), none.clone(), none]],
        "an export names a property its scope denies, as left decrypted or withheld"
    );
    let opened = engram_server::export::open_sealed_export(&d.p("exports/7/1/denied.sealed"), &keys(&config)).expect("opens");
    assert!(!opened.header.contains("salary"), "the file's header names a property the scope denies: {}", opened.header);
    assert!(opened.nodes.iter().all(|n| !n.contains(SALARY)), "{:?}", opened.nodes);
    let record = exports_on_the_trail(&d, &mut srv, &["denied.sealed"], 1);
    assert!(
        record.iter().all(|l| l.contains("\"decrypted\":[]") && !l.contains("salary")),
        "the record says a property the scope denies left decrypted: {record:#?}"
    );
    // A scope that only denies a property: carol reads every row, and the
    // note is left out of each.
    ok(&mut tad, "DENY READ ON GRAPH 7/1 PROPERTIES note TO payroll");
    let mut carol = session(srv.addr, "carol");
    let rows = ok(&mut carol, "CALL engram.export.nodes('P') YIELD properties RETURN properties ORDER BY properties.name");
    let names: Vec<String> = people(&rows).into_iter().map(|(n, _)| n).collect();
    assert_eq!(names, ["ann", "bob", "cy", "spy"]);
    assert!(rows.iter().all(|r| !format!("{r:?}").contains("notemark")), "{rows:?}");
    // Each that ran is on the audit trail: sid's two streams and three
    // files, and carol's stream.
    exports_on_the_trail(&d, &mut srv, &["\"label\":\"P\""], 6);
    drop(srv);
    assert!(holding(&d.p("exports"), "notemark").is_empty(), "an export holds a property its scope denies");
}

/// A relationship type's relationships leave the graph as a label's nodes
/// do: `engram.export.relationships` streams them to the client, and
/// `engram.export.file` with `{relationships: true}` writes them to a file,
/// each read as `RETURN r` reads it — an encrypted property decrypted only
/// for a session holding DECRYPT on it, and left out otherwise. The file
/// needs EXPORT, is sealed unless asked, is refused in the clear when it
/// names a property the session cannot decrypt, and every export of them is
/// on the audit trail, the type named. A session held to a scope exports
/// what its scope reads: a type it hides is refused by name, and a
/// relationship to a node it hides is not in the export.
#[test]
fn an_export_of_a_relationship_type_is_held_to_its_principals_keys_and_grants() {
    let d = Scratch::new("rels");
    let config = d.config(&d.exports());
    let mut srv = Server::start(&config, &d.p("data"));
    set_up(srv.addr);
    let mut dan = session(srv.addr, "dan");
    ok(
        &mut dan,
        &format!(
            "MATCH (a:P {{name: 'ann'}}), (b:P {{name: 'bob'}}) \
             CREATE (a)-[:PAID {{salary: '{SALARY}-pay', memo: 'june'}}]->(b), (a)-[:KNOWS {{since: 2020}}]->(b), \
             (a)-[:PAID {{salary: '{SALARY}-vault', memo: 'vault'}}]->(:Secret {{name: 'vault'}})"
        ),
    );
    let ends = ok(&mut dan, "MATCH (a:P {name: 'ann'}), (b:P {name: 'bob'}) RETURN id(a), id(b)");
    let (ann, bob) = (ends[0][0].clone(), ends[0][1].clone());
    // Alice holds DECRYPT on the salary: each relationship with its type, its
    // ends and its properties, the salary decrypted.
    let mut alice = session(srv.addr, "alice");
    let rows = ok(
        &mut alice,
        "CALL engram.export.relationships('PAID') YIELD id, elementId, type, startId, endId, properties \
         RETURN elementId = 'r:' + toString(id), type, startId, endId, properties ORDER BY properties.memo",
    );
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0][..4], [Value::Bool(true), s("PAID"), ann.clone(), bob.clone()], "{rows:?}");
    let pay = |salary: &str, memo: &str| {
        Value::Map([("memo".to_string(), s(memo)), ("salary".to_string(), s(&format!("{SALARY}-{salary}")))].into())
    };
    assert_eq!(rows[0][4], pay("pay", "june"));
    assert_eq!(rows[1][4], pay("vault", "vault"));
    // Dan holds none: the salary is left out, as `RETURN r` leaves it out.
    let rows = ok(&mut dan, "CALL engram.export.relationships('PAID') YIELD properties RETURN properties");
    assert_eq!(keys_of(&rows), vec![vec!["memo".to_string()]; 2]);
    // A file of them needs EXPORT, which carol does not hold.
    let mut carol = session(srv.addr, "carol");
    refused(
        &mut carol,
        "CALL engram.export.file('PAID', 'carol.sealed', {relationships: true}) YIELD rows RETURN rows",
        &["EXPORT"],
    );
    // Sealed by default: dan's names the type and holds no salary, opened or
    // not.
    let rows = ok(
        &mut dan,
        "CALL engram.export.file('PAID', 'paid.sealed', {relationships: true}) YIELD rows, sealed, withheld \
         RETURN rows, sealed, withheld",
    );
    assert_eq!(rows, vec![vec![Value::Int(2), Value::Bool(true), Value::List(vec![s("salary")].into())]]);
    let opened = engram_server::export::open_sealed_export(&d.p("exports/7/1/paid.sealed"), &keys(&config)).expect("opens");
    assert!(opened.header.contains("\"type\":\"PAID\""), "{}", opened.header);
    assert_eq!(opened.nodes.len(), 2, "{:?}", opened.nodes);
    for r in &opened.nodes {
        assert!(r.contains("\"type\":\"PAID\"") && r.contains("\"startId\"") && !r.contains(SALARY), "{r}");
    }
    // In the clear, for the key holder: a header, the two relationships and
    // the end, the salary decrypted.
    ok(
        &mut alice,
        "CALL engram.export.file('PAID', 'paid.jsonl', {relationships: true, cleartext: true, properties: ['memo', 'salary']}) \
         YIELD rows RETURN rows",
    );
    let text = std::fs::read_to_string(d.p("exports/7/1/paid.jsonl")).expect("the cleartext export");
    assert_eq!(text.lines().count(), 4, "{text}");
    assert!(text.contains(&format!("{SALARY}-pay")) && text.contains("\"elementId\":\"r:"), "{text}");
    // Named in the clear by a session that cannot decrypt it: refused by
    // name, and nothing is written.
    refused(
        &mut dan,
        "CALL engram.export.file('PAID', 'named.jsonl', {relationships: true, cleartext: true, properties: ['salary']}) \
         YIELD rows RETURN rows",
        &["DECRYPT", "`salary`"],
    );
    assert!(!d.p("exports/7/1/named.jsonl").exists(), "a refused export left a file");
    // A Parquet file of relationships is written as a label's nodes are, a
    // row each of its own columns and its properties (changed deliberately:
    // it was refused by name, as JSON lines only).
    let rows = ok(
        &mut alice,
        "CALL engram.export.file('PAID', 'paid.parquet', {relationships: true, format: 'parquet', cleartext: true}) \
         YIELD rows RETURN rows",
    );
    assert_eq!(rows, vec![vec![Value::Int(2)]]);
    let file = std::fs::File::open(d.p("exports/7/1/paid.parquet")).expect("the Parquet file");
    let builder = parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder::try_new(file).expect("a Parquet file");
    let columns: Vec<String> = builder.schema().fields().iter().map(|f| f.name().clone()).collect();
    assert_eq!(columns, ["id", "element_id", "type", "start_id", "end_id", "memo", "salary"]);

    // Held to a scope: sid reads the graph but the Secret label, the KNOWS
    // type and the memo.
    let mut tad = session(srv.addr, "tad");
    for q in [
        "CREATE ROLE scoped FOR REALM 7",
        "GRANT READ ON REALM 7 TO scoped",
        "DENY READ ON GRAPH 7/1 NODES Secret TO scoped",
        "DENY READ ON GRAPH 7/1 RELATIONSHIPS KNOWS TO scoped",
        "DENY READ ON GRAPH 7/1 PROPERTIES memo TO scoped",
        "GRANT ROLE scoped TO USER 'sid'",
    ] {
        ok(&mut tad, q);
    }
    let mut sid = session(srv.addr, "sid");
    assert_eq!(ok(&mut sid, "MATCH ()-[r:PAID]->() RETURN count(r)"), vec![vec![Value::Int(1)]]);
    let rows = ok(&mut sid, "CALL engram.export.relationships('PAID') YIELD startId, endId, properties RETURN startId, endId, properties");
    assert_eq!(rows, vec![vec![ann, bob, Value::Map(Default::default())]], "the scope's export is not what its MATCH reads");
    refused(&mut sid, "CALL engram.export.relationships('KNOWS') YIELD id RETURN id", &["`KNOWS`"]);
    // Every export of the type is on the record, the type named as one.
    let records = exports_on_the_trail(&d, &mut srv, &["\"label\":\"[:PAID]\""], 5);
    assert!(records.iter().any(|l| l.contains("sealed file") && l.contains("paid.sealed")), "{records:#?}");
    assert!(records.iter().any(|l| l.contains("cleartext file") && l.contains("\"decrypted\":[\"7/1/salary\"]")), "{records:#?}");
    drop(srv);
    assert!(holding(&d.p("data"), SALARY).is_empty(), "the data directory holds the salary in the clear");
}

#[test]
fn a_file_export_goes_only_to_the_export_directory() {
    // None configured: refused by name, and the stream offered instead.
    let d = Scratch::new("nodir");
    let config = d.config("");
    let srv = Server::start(&config, &d.p("data"));
    set_up(srv.addr);
    let mut alice = session(srv.addr, "alice");
    refused(
        &mut alice,
        "CALL engram.export.file('P', 'p.jsonl', {cleartext: true}) YIELD rows RETURN rows",
        &["[export] dir", "engram.export.nodes"],
    );
    drop(srv);
    // One inside the data directory: the boot is refused.
    let d = Scratch::new("inside");
    let config = d.config(&format!("[export]\ndir = '{}'\n", d.p("data/exports").display()));
    let out = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .arg("127.0.0.1:0")
        .arg("--data-dir")
        .arg(d.p("data"))
        .arg("--config")
        .arg(&config)
        .stdin(Stdio::null())
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "a server exported into its own data directory:\n{said}");
    assert!(said.contains("[export] dir") && said.contains("data directory"), "{said}");
    assert!(!d.p("data").join(engram_store::dirlock::LOCK_FILE).exists(), "the refused boot left its lock:\n{said}");
    assert!(!d.p("data/exports").exists(), "the refused export directory was made inside the data directory");
}

/// `LOAD CSV` over a connection: a file of its graph's own folder, for whoever
/// was given IMPORT and for nobody else, each opening on the audit trail.
#[test]
fn load_csv_reads_its_graphs_folder_for_whoever_was_given_import() {
    let d = Scratch::new("loadcsv");
    let folder = d.p("csv/7/1");
    std::fs::create_dir_all(&folder).expect("mkdir");
    #[cfg(unix)]
    for f in ["csv", "csv/7", "csv/7/1"] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(d.p(f), std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    std::fs::write(folder.join("people.csv"), "id,name\n1,csvmark_Ada\n2,csvmark_Bo,over\n").expect("write");
    let config = d.config(&format!("[load_csv]\ndir = '{}'\n", d.p("csv").display()));
    let mut srv = Server::start(&config, &d.p("data"));
    set_up(srv.addr);
    let load = "LOAD CSV WITH HEADERS FROM 'file:///people.csv' AS p CREATE (:Q {id: toInteger(p.id), name: p.name})";
    let mut dan = session(srv.addr, "dan");
    refused(&mut dan, load, &["IMPORT"]);
    let mut tad = session(srv.addr, "tad");
    ok(&mut tad, "CREATE ROLE loaders FOR REALM 7");
    ok(&mut tad, "GRANT IMPORT ON GRAPH 7/1 TO loaders");
    ok(&mut tad, "GRANT ROLE loaders TO USER 'dan'");
    let mut dan = session(srv.addr, "dan");
    ok(&mut dan, load);
    assert_eq!(ok(&mut dan, "MATCH (q:Q) RETURN count(q) AS n, sum(q.id) AS s"), vec![vec![Value::Int(2), Value::Int(3)]]);
    assert_eq!(
        ok(&mut dan, "CALL engram.load.csv('people.csv', {headers: true}) YIELD line, leftOut RETURN max(line) AS l, sum(leftOut) AS o"),
        vec![vec![Value::Int(3), Value::Int(1)]]
    );
    let says = refused(&mut dan, "LOAD CSV FROM 'none.csv' AS row RETURN row", &["no readable file"]);
    assert!(!says.contains(&d.0.display().to_string()), "a path of the server's was told: {says}");
    // The log tells what was left out, and nothing of the file.
    // Both are written beside the answer, so they are waited for.
    let until = Instant::now() + Duration::from_secs(30);
    let trail = || std::fs::read_to_string(d.p("trail/audit.jsonl")).unwrap_or_default();
    let openings = |trail: &str| trail.lines().filter(|l| l.contains("\"import\"")).count();
    while (openings(&trail()) < 3 || !srv.said().contains("more fields than the headers")) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    let log = srv.said();
    assert!(log.contains("more fields than the headers") && !log.contains("csvmark_"), "{log}");
    drop(srv);
    let trail = trail();
    let openings: Vec<&str> = trail.lines().filter(|l| l.contains("\"import\"")).collect();
    assert_eq!(openings.len(), 3, "{trail}");
    assert!(openings[0].contains("people.csv") && openings[2].contains("none.csv") && openings[2].contains("refused"), "{openings:?}");
    assert!(!trail.contains("csvmark_"), "what a file holds is on the trail");
}

/// With authentication off, a server any client reaches serves the CSV folder
/// only where its configuration says so by a word of its own: the boot is
/// refused without it, before anything listens.
#[test]
fn a_csv_folder_is_served_without_authentication_only_by_its_own_word() {
    let d = Scratch::new("loadcsvoff");
    std::fs::create_dir_all(d.p("csv")).expect("mkdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(d.p("csv"), std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    let boot = |word: &str| {
        let config = d.p("conf/off.toml");
        let text = format!(
            "{}\n[auth]\nmode = \"off\"\nallow_off_loopback = true\n\
             [audit]\nenabled = false\nallow_unaudited = true\n[load_csv]\ndir = '{}'\n{word}",
            pki().tls_section(),
            d.p("csv").display()
        );
        std::fs::write(&config, text).expect("write");
        let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .arg("0.0.0.0:0")
            .arg("--data-dir")
            .arg(d.p("data"))
            .arg("--config")
            .arg(&config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn the server");
        let mut said = String::new();
        for l in BufReader::new(child.stderr.take().expect("stderr")).lines().map_while(Result::ok) {
            said.push_str(&l);
            said.push('\n');
            if l.contains("listening on ") {
                break;
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        said
    };
    let said = boot("");
    assert!(!said.contains("listening on ") && said.contains("without_authentication"), "{said}");
    let said = boot("without_authentication = true\n");
    assert!(said.contains("listening on ") && said.contains("load_csv.without_authentication"), "{said}");
}

/// Give `dir` to the local users group to read: by its mode on Unix, by an
/// entry for `Users` in its access control list on Windows.
fn open_to_others(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    #[cfg(windows)]
    {
        let out = Command::new("icacls").arg(dir).args(["/grant", "*S-1-5-32-545:(OI)(CI)RX"]).output().expect("icacls");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }
}

/// An export holds a graph's data, sealed or in the clear, and the files in
/// the export directory take what it gives them (on Windows a file has no
/// list of its own): a directory that exists already and lets anyone but its
/// owner in is refused at boot, by name. One the server makes is its owner's
/// alone, and so is one already made so.
#[test]
fn an_export_directory_open_to_others_is_refused_at_boot() {
    let d = Scratch::new("opendir");
    let sec = |dir: PathBuf| SecurityConfig {
        export_dir: Some(dir),
        data_dir: Some(d.p("data")),
        ..SecurityConfig::default()
    };
    let open = d.p("open");
    std::fs::create_dir_all(&open).expect("dir");
    open_to_others(&open);
    match engram_server::export::sink_for(Some(&sec(open.clone())), None) {
        Err(e) => assert!(e.contains("[export] dir") && e.contains("open to others"), "{e}"),
        Ok(_) => panic!("an export directory others may read was taken as it was"),
    }
    let mine = d.p("mine");
    engram_keystore::create_dir_owner_only(&mine).expect("an owner-only directory");
    assert!(engram_server::export::sink_for(Some(&sec(mine)), None).expect("taken").is_some());
    assert!(engram_server::export::sink_for(Some(&sec(d.p("made"))), None).expect("made and taken").is_some());
}

#[test]
fn a_cleartext_export_under_the_production_profile_is_a_weakened_default_on_its_record() {
    use engram_graph::export::ExportFile;
    let d = Scratch::new("production");
    let sec = SecurityConfig {
        profile: engram_server::config::Profile::Production,
        export_dir: Some(d.p("exports")),
        data_dir: Some(d.p("data")),
        ..SecurityConfig::default()
    };
    let sink = engram_server::export::sink_for(Some(&sec), None).expect("the directory").expect("a sink");
    let file = ExportFile {
        realm: engram_key::Realm(7),
        ns: engram_key::Namespace(1),
        label: "P",
        of: engram_graph::export::ExportOf::Nodes,
        name: "p.jsonl",
        cleartext: true,
        format: engram_graph::export::ExportFormat::JsonLines,
        properties: &[],
        named: false,
        decrypted: &[],
        withheld: &[],
    };
    let mut w = sink.create(&file).expect("created");
    w.record(b"{\"id\":1}").expect("a record");
    let done = w.finish(1).expect("finished");
    let note = done.note.expect("a cleartext export under the production profile carries a note");
    assert!(note.contains("weakened") && note.contains("production"), "{note}");
    // A sealed one needs the store's keys: a store with none refuses it by name.
    let sealed = ExportFile { cleartext: false, name: "p.sealed", ..file };
    let e = sink.create(&sealed).err().expect("a sealed export with no keys");
    assert!(e.contains("not encrypted at rest"), "{e}");
}

/// The export directory is judged at boot, and again at each file export: a
/// directory opened to others after boot would hand them every export made
/// into it since, sealed or in the clear. So an export into a directory
/// others may now use is refused by name, and no file is made.
#[test]
fn an_export_directory_opened_to_others_after_boot_is_refused() {
    use engram_graph::export::{ExportFile, ExportFormat, ExportOf};
    let d = Scratch::new("opened-later");
    let sec = SecurityConfig {
        export_dir: Some(d.p("exports")),
        data_dir: Some(d.p("data")),
        ..SecurityConfig::default()
    };
    let sink = engram_server::export::sink_for(Some(&sec), None).expect("the directory").expect("a sink");
    let file = |name: &'static str| ExportFile {
        realm: engram_key::Realm(7),
        ns: engram_key::Namespace(1),
        label: "P",
        of: ExportOf::Nodes,
        name,
        cleartext: true,
        format: ExportFormat::JsonLines,
        properties: &[],
        named: false,
        decrypted: &[],
        withheld: &[],
    };
    // The control: the directory as boot made it takes an export.
    let mut w = sink.create(&file("before.jsonl")).expect("created");
    w.record(b"{\"id\":1}").expect("a record");
    w.finish(1).expect("finished");
    open_to_others(&d.p("exports"));
    let e = sink.create(&file("after.jsonl")).err().expect("an export into a directory opened to others");
    assert!(e.contains("[export] dir") && e.contains("open to others"), "refused by name: {e}");
    assert!(!d.p("exports/7/1/after.jsonl").exists(), "a refused export made its file");
}

/// A Parquet export's columns are the properties it names that its session
/// may read. One its scope denies is in no row, and was a column of nulls in
/// the file all the same — a column of a property the session may not read,
/// encrypted or not. It is no column at all, as it is no field of a JSON
/// line, and the file's header does not name it. An export naming only
/// properties its scope denies holds none, and its header says so with an
/// empty list, where an export of every property names none (the review of
/// the follow-up L-1359): both said `[]`, read as every property.
#[test]
fn a_parquet_export_naming_a_property_its_scope_denies_has_no_column_of_it() {
    let d = Scratch::new("scoped-parquet");
    let config = d.config(&d.exports());
    let srv = Server::start(&config, &d.p("data"));
    set_up(srv.addr);
    let mut tad = session(srv.addr, "tad");
    for q in [
        "CREATE ROLE scoped FOR REALM 7",
        "GRANT READ ON GRAPH 7/1 NODES P TO scoped",
        "DENY READ ON GRAPH 7/1 PROPERTIES note TO scoped",
        "DENY READ ON GRAPH 7/1 PROPERTIES salary TO scoped",
        "GRANT EXPORT ON GRAPH 7/1 TO scoped",
        "GRANT ROLE scoped TO USER 'sid'",
    ] {
        ok(&mut tad, q);
    }
    let mut dan = session(srv.addr, "dan");
    ok(&mut dan, "MATCH (n:P) SET n.note = 'notemark'");
    let mut sid = session(srv.addr, "sid");
    ok(
        &mut sid,
        "CALL engram.export.file('P', 'named.sealed', {format: 'parquet', properties: ['name', 'note', 'salary']}) \
         YIELD rows RETURN rows",
    );
    drop(srv);
    let opened = engram_server::export::open_sealed_export(&d.p("exports/7/1/named.sealed"), &keys(&config)).expect("opens");
    let whole = d.p("named.parquet");
    std::fs::write(&whole, &opened.parquet).expect("write");
    let (columns, people) = parquet_people(&whole);
    assert!(
        !columns.iter().any(|c| c == "note" || c == "salary"),
        "a column of a property the scope denies: {columns:?}"
    );
    assert!(columns.iter().any(|c| c == "name"), "{columns:?}");
    assert_eq!(people.len(), 2, "{people:?}");
    assert!(!opened.header.contains("note") && !opened.header.contains("salary"), "{}", opened.header);

    // Named, every one denied: no property column, and a header naming none.
    let srv = Server::start(&config, &d.p("data"));
    let mut sid = session(srv.addr, "sid");
    for (name, options) in [
        ("denied.sealed", "{format: 'parquet', properties: ['note', 'salary']}"),
        ("every.sealed", "{format: 'parquet'}"),
    ] {
        ok(&mut sid, &format!("CALL engram.export.file('P', '{name}', {options}) YIELD rows RETURN rows"));
    }
    drop(srv);
    let header = |name: &str| {
        let opened = engram_server::export::open_sealed_export(&d.p(&format!("exports/7/1/{name}")), &keys(&config)).expect("opens");
        let whole = d.p(&format!("{name}.parquet"));
        std::fs::write(&whole, &opened.parquet).expect("write");
        let reader = parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder::try_new(
            std::fs::File::open(&whole).expect("the Parquet file"),
        )
        .expect("a Parquet file");
        let columns: Vec<String> = reader.schema().fields().iter().map(|f| f.name().clone()).collect();
        (opened.header, columns)
    };
    let (denied, columns) = header("denied.sealed");
    assert!(
        !columns.iter().any(|c| c == "name" || c == "note" || c == "salary"),
        "a property column in an export naming only denied ones: {columns:?}"
    );
    assert!(denied.contains("\"properties\":[]"), "the header of an export naming only denied properties: {denied}");
    let (every, columns) = header("every.sealed");
    assert!(columns.iter().any(|c| c == "name"), "{columns:?}");
    assert!(
        !every.contains("\"properties\""),
        "an export of every property is described as one naming properties, as one naming only denied ones is: {every}"
    );
}
