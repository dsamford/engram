#![allow(clippy::disallowed_methods)]
//! The release candidate (Lore main 327, the build production a loaded server
//! runs) serves a key table this build's `keystore change-custodian` moved
//! to OpenBao, and one whose change stopped before its switch, as it served
//! it before (P-custodian-migration, the design's section 4): the change
//! writes the table, its ledger and its record in OpenBao in the formats the
//! release candidate reads, and writes no witness of the table in the data
//! directory — this build's witness format is one the release candidate
//! refuses, and a witness it refuses stops its boot.
//!
//! Gated on `ENGRAM_TEST_COMPAT_SERVER_BIN`, the path of the release
//! candidate's Linux binary (`engram-server-new` of rc.327, sha256
//! `bc55330033b5f1befd3cfa07338853750e23811ba6278ca3dda168ea997a5788`, or the
//! one in the `v0.3.0-rc.327` image, whose digest
//! `ENGRAM_TEST_COMPAT_SERVER_SHA256` names): checked against its digest
//! before it is run, and no older revision is rebuilt. Without it the cases
//! say SKIP. They run on Linux, over TLS, against the in-process OpenBao
//! stand-in.

#[path = "../../engram-bao/tests/support/mock.rs"]
mod mock;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_test_tls::{Stream, pki};
use mock::MockBao;

/// The digest of rc.327's `engram-server-new`, as recorded when it was
/// built.
const RC327_SHA256: &str = "bc55330033b5f1befd3cfa07338853750e23811ba6278ca3dda168ea997a5788";

/// The release candidate's binary, checked against its digest, or `None`,
/// said as a SKIP, where `ENGRAM_TEST_COMPAT_SERVER_BIN` is not set.
fn release_candidate() -> Option<PathBuf> {
    let Ok(bin) = std::env::var("ENGRAM_TEST_COMPAT_SERVER_BIN") else {
        eprintln!("SKIP: ENGRAM_TEST_COMPAT_SERVER_BIN is not set, so the release candidate was not run");
        return None;
    };
    let bin = PathBuf::from(bin);
    let bytes = std::fs::read(&bin).unwrap_or_else(|e| panic!("the release candidate's binary {}: {e}", bin.display()));
    let digest: String = ring::digest::digest(&ring::digest::SHA256, &bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let expected = std::env::var("ENGRAM_TEST_COMPAT_SERVER_SHA256").unwrap_or_else(|_| RC327_SHA256.into());
    assert_eq!(digest, expected, "{} is not the release candidate's binary", bin.display());
    Some(bin)
}

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-rc-custody-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        for s in ["conf", "secrets", "data"] {
            std::fs::create_dir_all(d.join(s)).expect("dir");
        }
        Dir(d)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn secret(&self, name: &str, value: &str) -> String {
        let p = self.p(&format!("secrets/{name}"));
        std::fs::write(&p, value).expect("write");
        format!("'file:{}'", p.display())
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn phc() -> String {
    engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash")
}

/// Users alice (realm 7) and bob (realm 8), able to read and write their
/// realm, and tad, realm 7's administrator; namespace 1 of each.
fn accounts(d: &Dir) -> String {
    let mut t = String::from(
        "[[auth.role]]\nname = \"r7\"\nrealm = 7\n[[auth.role]]\nname = \"r8\"\nrealm = 8\n\
         [[auth.grant]]\nrole = \"r7\"\naction = \"read\"\nresource = \"realm:7\"\n\
         [[auth.grant]]\nrole = \"r7\"\naction = \"write\"\nresource = \"realm:7\"\n\
         [[auth.grant]]\nrole = \"r8\"\naction = \"read\"\nresource = \"realm:8\"\n\
         [[auth.grant]]\nrole = \"r8\"\naction = \"write\"\nresource = \"realm:8\"\n\
         [[namespace]]\nrealm = 7\nnamespace = 1\n[[namespace]]\nrealm = 8\nnamespace = 1\n",
    );
    for (who, realms, roles) in [("alice", "[7]", "[\"r7\"]"), ("bob", "[8]", "[\"r8\"]"), ("tad", "[7]", "[\"tenant_admin:7\"]")] {
        t.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = {realms}\nroles = {roles}\n",
            d.secret(&format!("{who}.phc"), &phc())
        ));
    }
    t
}

/// The configuration before the change, with no `[keys]`, as a loaded server's;
/// and the one after, naming OpenBao over the same key table.
fn configs(d: &Dir, bao: &MockBao) -> (PathBuf, PathBuf) {
    let common = format!("[auth]\nadmin_step_up = false\n{}\n{}\n", accounts(d), pki().tls_section());
    let current = d.p("conf/current.toml");
    std::fs::write(&current, &common).expect("write");
    let target = d.p("conf/target.toml");
    std::fs::write(
        &target,
        format!(
            "{common}[bao]\naddress = \"{}\"\n[bao.auth]\nmethod = \"token\"\ntoken = {}\n[keys]\nkeystore = '{}'\ncustodian = \"bao\"\n",
            bao.address(),
            d.secret("bao-token", "root"),
            d.p("data.keys/keystore").display()
        ),
    )
    .expect("write");
    (current, target)
}

struct Proc {
    child: std::process::Child,
    lines: std::sync::mpsc::Receiver<String>,
    said: Vec<String>,
}

impl Proc {
    fn start(bin: &Path, config: &Path, data: &Path) -> Proc {
        let _ = std::fs::remove_file(data.join(engram_store::dirlock::LOCK_FILE));
        let mut child = Command::new(bin)
            .arg("127.0.0.1:0")
            .arg("--data-dir")
            .arg(data)
            .arg("--config")
            .arg(config)
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn");
        let (tx, lines) = std::sync::mpsc::channel();
        let err = child.stderr.take().expect("stderr");
        std::thread::spawn(move || {
            for l in BufReader::new(err).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        Proc {
            child,
            lines,
            said: Vec::new(),
        }
    }
    fn addr(&mut self) -> SocketAddr {
        let deadline = Instant::now() + Duration::from_secs(90);
        while let Ok(l) = self.lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            self.said.push(l.clone());
            if l.contains("listening on") {
                return l.rsplit("://").next().expect("addr").trim().parse().expect("addr");
            }
        }
        panic!("never listened: {:?}", self.said)
    }
    fn settle(&mut self) {
        while let Ok(l) = self.lines.recv_timeout(Duration::from_millis(500)) {
            self.said.push(l);
        }
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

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

/// A session of `who`, over TLS verified against the harness's authority.
fn session(addr: SocketAddr, who: &str) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70);
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    assert_eq!(read_one(&mut sock).0, 0x70, "{who} logs on");
    sock
}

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
            other => panic!("{q}: unexpected 0x{other:02X}: {f:?}"),
        }
    }
}

/// What the server at `addr` answers alice and bob.
fn answers(addr: SocketAddr) -> Vec<Vec<Vec<Value>>> {
    let mut alice = session(addr, "alice");
    let mut bob = session(addr, "bob");
    vec![
        ok(&mut alice, "MATCH (n:P) RETURN n.name, n.salary ORDER BY n.name"),
        ok(&mut alice, "MATCH (n:Kept) RETURN n.v ORDER BY n.v"),
        ok(&mut bob, "MATCH (n:Kept) RETURN n.v ORDER BY n.v"),
    ]
}

/// The release candidate `rc` serving the data directory under `config`,
/// seeded — an encrypted column of realm 7's graph and a value under it,
/// values of realms 7 and 8 — and stopped. What it answered.
fn seeded_by(rc: &Path, config: &Path, data: &Path) -> Vec<Vec<Vec<Value>>> {
    let mut p = Proc::start(rc, config, data);
    let addr = p.addr();
    let mut tad = session(addr, "tad");
    for q in [
        "CREATE ROLE payroll FOR REALM 7",
        "GRANT ROLE payroll TO USER 'alice'",
        "CREATE COLUMN KEY hr ON GRAPH 7/1",
        "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr",
        "GRANT DECRYPT ON GRAPH 7/1 PROPERTIES salary TO payroll",
    ] {
        ok(&mut tad, q);
    }
    ok(&mut session(addr, "alice"), "CREATE (:P {name: 'ann', salary: 'sealed-salary-41'})");
    ok(&mut session(addr, "alice"), "CREATE (:Kept {v: 'seven'})");
    ok(&mut session(addr, "bob"), "CREATE (:Kept {v: 'eight'})");
    answers(addr)
}

/// The release candidate `rc` serving the data directory under `config`:
/// what it answers, and what it said.
fn served_by(rc: &Path, config: &Path, data: &Path) -> (Vec<Vec<Vec<Value>>>, Vec<String>) {
    let mut p = Proc::start(rc, config, data);
    let addr = p.addr();
    let answered = answers(addr);
    p.settle();
    (answered, p.said.clone())
}

/// A store the release candidate seeded under the keystore beside its data
/// directory, moved to OpenBao by this build's ceremony, is served by the
/// release candidate under `custodian = "bao"` with every answer it gave
/// before, its table found neither restored nor its witness refused.
#[test]
fn the_release_candidate_serves_a_key_table_the_custodian_change_moved() {
    let Some(rc) = release_candidate() else {
        return;
    };
    let bao = MockBao::start(Duration::from_secs(3600));
    let d = Dir::new("moved");
    let (current, target) = configs(&d, &bao);
    let before = seeded_by(&rc, &current, &d.p("data"));
    let out = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(["keystore", "change-custodian", "--config"])
        .arg(&current)
        .arg("--target-config")
        .arg(&target)
        .args(["--to", "bao", "--data-dir"])
        .arg(d.p("data"))
        .stdin(Stdio::null())
        .output()
        .expect("run the ceremony");
    let told = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "the change was refused: {told}");
    let (after, said) = served_by(&rc, &target, &d.p("data"));
    assert_eq!(after, before, "the release candidate does not serve the moved table as it served it before");
    let wrong: Vec<&String> = said
        .iter()
        .filter(|l| l.contains("restored") || l.contains("witness") || l.contains("not configured"))
        .collect();
    assert!(wrong.is_empty(), "the release candidate's boot over the moved table: {wrong:?}");
}

/// A change refused after it took the table — stopped once the table is
/// held to its record in OpenBao, before its switch — leaves a table the
/// release candidate serves under the configuration it served it with
/// before, every answer as it was.
#[test]
fn the_release_candidate_serves_a_key_table_whose_custodian_change_stopped_before_its_switch() {
    let Some(rc) = release_candidate() else {
        return;
    };
    let bao = MockBao::start(Duration::from_secs(3600));
    let d = Dir::new("stopped");
    let (current, target) = configs(&d, &bao);
    let before = seeded_by(&rc, &current, &d.p("data"));
    let args: Vec<String> = [
        "change-custodian".to_string(),
        "--config".into(),
        current.display().to_string(),
        "--target-config".into(),
        target.display().to_string(),
        "--to".into(),
        "bao".into(),
        "--data-dir".into(),
        d.p("data").display().to_string(),
    ]
    .into();
    let ran = engram_observe::with_crash_at("admin.custodian_change_between_anchoring_and_the_switch", || {
        engram_server::keystore::command(&args)
    });
    assert!(ran.is_err(), "the change was not stopped before its switch");
    let (after, said) = served_by(&rc, &current, &d.p("data"));
    assert_eq!(after, before, "the release candidate does not serve the table a stopped change left");
    let wrong: Vec<&String> = said.iter().filter(|l| l.contains("restored") || l.contains("witness")).collect();
    assert!(wrong.is_empty(), "the release candidate's boot over the table a stopped change left: {wrong:?}");
}
