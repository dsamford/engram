#![allow(clippy::disallowed_methods)]
//! A copy of a store whose keys OpenBao holds, opened elsewhere — a bench
//! pod's copy of production's data directory and key table (P-custodian-
//! migration, L-2060) — under the same Transit keys, with its key table's
//! generation recorded at a place of its own: `[keys] anchor_mount` naming a
//! KV mount of the copy's, so its record is
//! `<anchor_mount>/data/<transit_prefix>key-table`, never the source's.
//!
//! Its first boot finds nothing at its own place for a table that records
//! holding its generation at the source's, and treats the table as restored:
//! every key's fence closed, every live realm moved to a fresh generation
//! wrapped by the realm's existing Transit key, an encrypted column's key
//! closed until it is rotated. So it seals nothing under the nonce streams
//! the source seals under, and writes nothing at the source's record.
//!
//! What it needs of OpenBao is the least policy the book gives a copy:
//! decrypt with the source's Transit keys, encrypt by its exact path with
//! the key of each live realm of the table as copied, and with no
//! namespace's — `update` and never `create`, the key type the only
//! parameter, so no key is made — its own record at its own mount, and its
//! token's renewal. Its role is AppRole with a secret id used up by one
//! login, so its access ends with its token: no second login is possible.
//!
//! On the stand-in only: these cases hold a login's token to a policy, use
//! up a secret id, cap a token's life and read the request log, none of
//! which a real OpenBao gives a test token.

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

static SEQ: AtomicU64 = AtomicU64::new(0);

/// The source's Transit keys' prefix, as production names its own.
const PREFIX: &str = "engram0-realm-";

/// The KV mount the copy records its key table's generation at.
const BENCH_KV: &str = "engram-bench-kv";

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-copy-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        for s in ["conf", "secrets", "src/data", "bench/data"] {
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

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

fn phc() -> String {
    engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash")
}

/// Accounts: alice (realm 7) and bob (realm 8), each able to read and write
/// their realm, and tad, realm 7's own administrator; namespace 1 of each.
fn accounts(d: &Dir) -> String {
    let mut t = String::from(
        "[[auth.role]]\nname = \"r7\"\nrealm = 7\n[[auth.role]]\nname = \"r8\"\nrealm = 8\n\
         [[auth.grant]]\nrole = \"r7\"\naction = \"read\"\nresource = \"realm:7\"\n\
         [[auth.grant]]\nrole = \"r7\"\naction = \"write\"\nresource = \"realm:7\"\n\
         [[auth.grant]]\nrole = \"r8\"\naction = \"read\"\nresource = \"realm:8\"\n\
         [[auth.grant]]\nrole = \"r8\"\naction = \"write\"\nresource = \"realm:8\"\n\
         [[namespace]]\nrealm = 7\nnamespace = 1\n[[namespace]]\nrealm = 8\nnamespace = 1\n",
    );
    for (who, realms, roles) in [
        ("alice", "[7]", "[\"r7\"]"),
        ("bob", "[8]", "[\"r8\"]"),
        ("tad", "[7]", "[\"tenant_admin:7\"]"),
    ] {
        t.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = {realms}\nroles = {roles}\n",
            d.secret(&format!("{who}.phc"), &phc())
        ));
    }
    t
}

/// The source's configuration: production after its move to OpenBao, its
/// Transit keys under [`PREFIX`], its record at the default KV mount.
fn source_config(d: &Dir, bao: &MockBao) -> PathBuf {
    let path = d.p("conf/source.toml");
    std::fs::write(
        &path,
        format!(
            "[auth]\nadmin_step_up = false\n{}\n{}\n[bao]\naddress = \"{}\"\n[bao.auth]\nmethod = \"token\"\ntoken = {}\n\
             [keys]\nkeystore = {}\ncustodian = \"bao\"\ntransit_prefix = \"{PREFIX}\"\n",
            accounts(d),
            pki().tls_section(),
            bao.address(),
            d.secret("root-token", "root"),
            lit(&d.p("src/keys/keystore")),
        ),
    )
    .expect("write the configuration");
    path
}

/// The copy's configuration: the source's Transit mount and prefix, its
/// record at `anchor_mount`, no rotation on a schedule, connected by
/// `bao_section`, `more` in `[bao]`.
fn copy_config(d: &Dir, bao_section: &str, anchor_mount: &str) -> PathBuf {
    let path = d.p("conf/copy.toml");
    std::fs::write(
        &path,
        format!(
            "[auth]\nadmin_step_up = false\n{}\n{}\n{bao_section}\n[keys]\nkeystore = {}\ncustodian = \"bao\"\n\
             transit_prefix = \"{PREFIX}\"\nanchor_mount = \"{anchor_mount}\"\nrotate_every_days = 0\n\
             bookmark_rotation_days = 0\ncolumn_rotation_days = 0\n",
            accounts(d),
            pki().tls_section(),
            lit(&d.p("bench/keys/keystore")),
        ),
    )
    .expect("write the configuration");
    path
}

/// A `[bao]` section that logs in by AppRole as the bench's role, its secret
/// id read from a file, with `more` lines.
fn approle_section(d: &Dir, bao: &MockBao, more: &str) -> String {
    format!(
        "[bao]\naddress = \"{}\"\n{more}[bao.auth]\nmethod = \"approle\"\nrole_id = \"engram-bench\"\nsecret_id = {}\n",
        bao.address(),
        d.secret("bench-secret-id", "minted-for-the-slot")
    )
}

/// The least policy a copy holds (encryption.md, "Moving the keys between
/// the keystore and OpenBao"): decrypt with the source's keys, its own
/// record at its own mount, its token's renewal, and, for each of `keys`
/// ([`copied_realms_keys`]), the source's Transit keys by exact path,
/// encrypt and a key's idempotent making with no parameter but its type,
/// `update` alone, so no key can be made.
fn copy_policy(keys: &[String]) -> String {
    let mut hcl = format!(
        "path \"transit/decrypt/{PREFIX}*\" {{ capabilities = [\"update\"] }}\n\
         path \"{BENCH_KV}/data/{PREFIX}key-table\" {{ capabilities = [\"create\", \"read\", \"update\"] }}\n\
         path \"{BENCH_KV}/data/{PREFIX}key-table-columns\" {{ capabilities = [\"create\", \"read\", \"update\"] }}\n\
         path \"{BENCH_KV}/metadata/{PREFIX}key-table\" {{ capabilities = [\"read\"] }}\n\
         path \"{BENCH_KV}/metadata/{PREFIX}key-table-columns\" {{ capabilities = [\"read\"] }}\n\
         path \"auth/token/renew-self\" {{ capabilities = [\"update\"] }}\n"
    );
    for k in keys {
        hcl.push_str(&format!(
            "path \"transit/keys/{k}\" {{\n  capabilities = [\"update\"]\n  allowed_parameters = {{ \"type\" = [\"aes256-gcm96\"] }}\n}}\n\
             path \"transit/encrypt/{k}\" {{ capabilities = [\"update\"] }}\n"
        ));
    }
    hcl
}

/// The Transit key of each live realm of the key table as it was copied to
/// the bench — `<prefix><realm>` for realm 0, each tenant realm and the
/// bookmarks' and audit trail's realms — by name: the keys the book says a
/// copy's policy grants encrypt with, by exact path, since its first boot
/// moves each of those realms to a fresh generation its key wraps. No
/// namespace's key (`<prefix><realm>-ns-<namespace>`): the copy only
/// decrypts with those, unless a column key is rotated on it.
fn copied_realms_keys(d: &Dir) -> Vec<String> {
    use engram_crypto::KeyTable;
    let table = engram_keystore::FileKeyTable::open_read_only(&d.p("bench/keys/keystore.table")).expect("the copy's table");
    let mut keys = std::collections::BTreeSet::new();
    for realm in table.realms().expect("realms") {
        for id in table.keys(realm).expect("keys") {
            if id.ns.is_none() && matches!(table.get(id).expect("row"), Some(engram_crypto::KeyRow::Live { .. })) {
                keys.insert(format!("{PREFIX}{}", realm.0));
            }
        }
    }
    keys.into_iter().collect()
}

// ─── The server ─────────────────────────────────────────────────────────────

struct Proc {
    child: std::process::Child,
    lines: std::sync::mpsc::Receiver<String>,
    said: Vec<String>,
}

impl Proc {
    fn start(config: &Path, data: &Path) -> Proc {
        let _ = std::fs::remove_file(data.join(engram_store::dirlock::LOCK_FILE));
        let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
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
    fn wait_for(&mut self, needle: &str) -> Option<String> {
        let deadline = Instant::now() + Duration::from_secs(90);
        while let Ok(l) = self.lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            self.said.push(l.clone());
            if l.contains(needle) {
                return Some(l);
            }
        }
        None
    }
    fn settle(&mut self) {
        while let Ok(l) = self.lines.recv_timeout(Duration::from_millis(500)) {
            self.said.push(l);
        }
    }
    fn addr(&mut self) -> SocketAddr {
        let l = self
            .wait_for("listening on")
            .unwrap_or_else(|| panic!("never listened: {:?}", self.said));
        l.rsplit("://").next().expect("addr").trim().parse().expect("addr")
    }
    /// The process's exit, within a minute.
    fn exited(&mut self) -> std::process::ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(st) = self.child.try_wait().expect("wait") {
                self.settle();
                return st;
            }
            assert!(Instant::now() < deadline, "the server kept running: {:?}", self.said);
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    fn kill(self) {
        drop(self);
        std::thread::sleep(Duration::from_millis(200));
    }
}

impl Drop for Proc {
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

fn field_of(f: &[Value], key: &str) -> String {
    match f.first() {
        Some(Value::Map(m)) => match m.get(key) {
            Some(Value::Str(c)) => c.clone(),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

/// A session of `who`, over TLS verified against the harness's authority:
/// the LOGON's reply, and the session.
fn logon(addr: SocketAddr, who: &str) -> (u8, Vec<Value>, Stream) {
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
    let (tag, f) = read_one(&mut sock);
    (tag, f, sock)
}

fn session(addr: SocketAddr, who: &str) -> Stream {
    let (tag, f, sock) = logon(addr, who);
    assert_eq!(tag, 0x70, "{who} logs on: {f:?}");
    sock
}

/// RUN + PULL: the records, or the refusal's code and message.
fn run_told(sock: &mut Stream, q: &str) -> Result<Vec<Vec<Value>>, (String, String)> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_one(sock);
    if tag != 0x70 {
        let told = (field_of(&f, "code"), field_of(&f, "message"));
        let _ = read_one(sock);
        sock.write_all(&msg(0x0F, vec![])).expect("reset");
        let _ = read_one(sock);
        return Err(told);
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
            0x7F => {
                let told = (field_of(&f, "code"), field_of(&f, "message"));
                sock.write_all(&msg(0x0F, vec![])).expect("reset");
                let _ = read_one(sock);
                return Err(told);
            }
            other => panic!("unexpected 0x{other:02X}"),
        }
    }
}

fn ok(sock: &mut Stream, q: &str) -> Vec<Vec<Value>> {
    run_told(sock, q).unwrap_or_else(|c| panic!("{q}: {c:?}"))
}

type Answers = Vec<Vec<Vec<Value>>>;

/// What the server at `addr` answers alice and bob.
fn answers(addr: SocketAddr) -> Answers {
    let mut alice = session(addr, "alice");
    let mut bob = session(addr, "bob");
    vec![
        ok(&mut alice, "MATCH (n:P) RETURN n.name, n.salary ORDER BY n.name"),
        ok(&mut alice, "MATCH (n:Kept) RETURN n.v ORDER BY n.v"),
        ok(&mut bob, "MATCH (n:Kept) RETURN n.v ORDER BY n.v"),
    ]
}

// ─── The source, and its copy ───────────────────────────────────────────────

/// Every file under `from`, copied to the same place under `to`, the locks a
/// killed server left excepted.
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("dir");
    for e in std::fs::read_dir(from).expect("read the directory") {
        let e = e.expect("an entry");
        let name = e.file_name();
        if name.to_string_lossy().ends_with(".lock") || name == engram_store::dirlock::LOCK_FILE {
            continue;
        }
        if e.path().is_dir() {
            copy_tree(&e.path(), &to.join(&name));
        } else {
            std::fs::copy(e.path(), to.join(&name)).expect("copy a file");
        }
    }
}

/// The source, served under OpenBao and seeded — an encrypted column of
/// realm 7's graph and a value under it, values of realms 7 and 8 — and
/// stopped; then copied as the bench copies production: the data directory
/// and the key table with its ledger, no audit trail, no keystore (there is
/// none). What the source answered.
struct Source {
    d: Dir,
    bao: MockBao,
    config: PathBuf,
    answers: Answers,
}

fn source(tag: &str) -> Source {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.mount_kv(BENCH_KV);
    let d = Dir::new(tag);
    let config = source_config(&d, &bao);
    let mut p = Proc::start(&config, &d.p("src/data"));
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
    let answers = answers(addr);
    p.kill();
    copy_tree(&d.p("src/data"), &d.p("bench/data"));
    std::fs::create_dir_all(d.p("bench/keys")).expect("dir");
    for f in ["keystore.table", "keystore.table.ledger"] {
        std::fs::copy(d.p(&format!("src/keys/{f}")), d.p(&format!("bench/keys/{f}"))).expect("copy the key table");
    }
    assert!(!d.p("src/keys/keystore").exists(), "the control: under OpenBao there is no keystore to copy");
    Source { d, bao, config, answers }
}

impl Source {
    /// The source's record in OpenBao: its fields and its version.
    fn record(&self) -> (Option<std::collections::BTreeMap<String, String>>, u64) {
        let path = format!("{PREFIX}key-table");
        (self.bao.kv(&path), self.bao.kv_version_at("secret", &path))
    }

    /// Every request since `from` that wrote at the source's record.
    fn writes_at_the_source(&self, from: usize) -> Vec<String> {
        self.bao.log()[from..]
            .iter()
            .filter(|l| !l.starts_with("GET") && l.contains(&format!("secret/data/{PREFIX}key-table")))
            .cloned()
            .collect()
    }
}

/// A copy booted with its record at a KV mount of its own writes nothing at
/// the source's: the source's record keeps its fields and its version, and
/// no request wrote there. Its table records holding its generation at the
/// source's place and finds nothing at its own, so its first boot treats it
/// as restored — every fence closed, every live realm moved to a fresh
/// generation, which the realm's existing Transit key wraps — and records
/// the generation at its own place. It answers every read the source
/// answered and takes writes; the source, booted again after, finds its
/// table at its record, current.
#[test]
fn a_copy_booted_at_its_own_anchor_writes_nothing_at_the_sources() {
    let src = source("own-anchor");
    let d = &src.d;
    let before = src.record();
    assert!(before.0.as_ref().is_some_and(|f| f.contains_key("generation")), "the control: the source's record: {before:?}");
    let keys = src.bao.keys();
    let asked = src.bao.log().len();
    let copy = copy_config(d, &format!(
        "[bao]\naddress = \"{}\"\n[bao.auth]\nmethod = \"token\"\ntoken = {}\n",
        src.bao.address(),
        d.secret("root-token", "root")
    ), BENCH_KV);
    let mut p = Proc::start(&copy, &d.p("bench/data"));
    let addr = p.addr();
    assert_eq!(answers(addr), src.answers, "the copy does not answer as the source did");
    ok(&mut session(addr, "alice"), "CREATE (:Kept {v: 'on the copy'})");
    ok(&mut session(addr, "bob"), "CREATE (:Kept {v: 'on the copy too'})");
    p.settle();
    let restored = p.said.iter().find(|l| l.contains("treated as a restored table") && l.contains(BENCH_KV));
    assert!(restored.is_some(), "the copy's boot did not treat its table as restored at its own place: {:?}", p.said);
    p.kill();
    assert_eq!(src.writes_at_the_source(asked), Vec::<String>::new(), "the copy wrote at the source's record");
    assert_eq!(src.record(), before, "the source's record changed under the copy");
    let own = src.bao.kv_at(BENCH_KV, &format!("{PREFIX}key-table")).expect("the copy recorded its generation at its own place");
    let table = engram_keystore::FileKeyTable::open_read_only(&d.p("bench/keys/keystore.table")).expect("the copy's table");
    assert_eq!(own.get("generation"), Some(&table.generation().to_string()), "{own:?}");
    assert_eq!(src.bao.keys(), keys, "the copy made a Transit key");

    // The source, untouched.
    let mut p = Proc::start(&src.config, &d.p("src/data"));
    let addr = p.addr();
    assert_eq!(answers(addr), src.answers);
    p.settle();
    let wrong: Vec<&String> = p.said.iter().filter(|l| l.contains("restored")).collect();
    assert!(wrong.is_empty(), "the source took its table for a restored one after the copy ran: {wrong:?}");
}

/// A copy served under the least policy a copy holds, logged in by AppRole
/// with a secret id one login uses up, boots — its table treated as
/// restored, its realms moved to fresh generations under their existing
/// Transit keys — answers every read the source answered, the encrypted
/// column through its DECRYPT grant included, and takes writes, asking
/// OpenBao for nothing the policy does not grant: no Transit key is made, no
/// path outside it is asked, and the audit trail is kept as the source keeps
/// it.
#[test]
fn a_copy_served_under_its_least_policy_answers_every_read_and_takes_writes() {
    let src = source("least");
    let d = &src.d;
    let keys = src.bao.keys();
    let granted = copied_realms_keys(d);
    assert!(
        keys.iter().any(|k| k.contains("-ns-") && !granted.contains(k)),
        "the control: a namespace's Transit key, which the copy is not granted encrypt with: {keys:?}, {granted:?}"
    );
    src.bao.add_approle_single_use("engram-bench", "minted-for-the-slot");
    src.bao.grant_only(mock::policy(&copy_policy(&granted)));
    let asked = src.bao.log().len();
    let copy = copy_config(d, &approle_section(d, &src.bao, ""), BENCH_KV);
    let mut p = Proc::start(&copy, &d.p("bench/data"));
    let addr = p.addr();
    assert_eq!(answers(addr), src.answers, "the copy does not answer as the source did");
    ok(&mut session(addr, "alice"), "CREATE (:Kept {v: 'on the copy'})");
    ok(&mut session(addr, "bob"), "CREATE (:Kept {v: 'on the copy too'})");
    let mut alice = session(addr, "alice");
    assert_eq!(
        ok(&mut alice, "MATCH (n:Kept) RETURN n.v ORDER BY n.v"),
        vec![vec![s("on the copy")], vec![s("seven")]],
        "the copy's write did not land"
    );
    p.settle();
    assert!(
        p.said.iter().any(|l| l.contains("treated as a restored table")),
        "the control: the copy's boot treated its table as restored: {:?}",
        p.said
    );
    assert!(
        src.bao.log()[asked..].iter().any(|l| *l == format!("POST transit/encrypt/{PREFIX}7")),
        "the control: realm 7's fresh generation was wrapped by its existing Transit key: {:?}",
        src.bao.log()
    );
    assert_eq!(src.bao.refused_by_policy(), Vec::<String>::new(), "the copy asked for what its policy does not grant");
    assert_eq!(src.bao.keys(), keys, "the copy made a Transit key");
    assert!(
        d.p("bench/data.audit/audit.wal").is_file(),
        "the copy keeps no audit trail beside its data directory, as the source does"
    );
}

/// A copy whose role's secret id one login used up has no way to log in
/// again: when its token reaches its longest life, renewed or not, its
/// realms' keys are asked of OpenBao at their next verification and not
/// had, and its statements are refused as keys unavailable — its access
/// ended with its token, with nothing revoked.
#[test]
fn a_copy_on_a_single_use_secret_id_loses_its_keys_when_its_token_ends() {
    let src = source("single-use");
    let d = &src.d;
    src.bao.add_approle_single_use("engram-bench", "minted-for-the-slot");
    src.bao.grant_only(mock::policy(&copy_policy(&copied_realms_keys(d))));
    src.bao.set_token_max_ttl(Some(Duration::from_secs(10)));
    let copy = copy_config(d, &approle_section(d, &src.bao, "verify_every_secs = 1\n"), BENCH_KV);
    let mut p = Proc::start(&copy, &d.p("bench/data"));
    let addr = p.addr();
    let mut alice = session(addr, "alice");
    assert_eq!(ok(&mut alice, "MATCH (n:Kept) RETURN n.v"), vec![vec![s("seven")]], "the control: the copy serves");
    let deadline = Instant::now() + Duration::from_secs(60);
    let refused = loop {
        std::thread::sleep(Duration::from_millis(500));
        let (tag, f, mut sock) = logon(addr, "alice");
        if tag != 0x70 {
            break (field_of(&f, "code"), field_of(&f, "message"));
        }
        match run_told(&mut sock, "MATCH (n:Kept) RETURN n.v") {
            Err(told) => break told,
            Ok(_) => assert!(Instant::now() < deadline, "the copy kept its keys past its token's end: {:?}", src.bao.logins_refused()),
        }
    };
    assert!(refused.0.starts_with("Neo.TransientError"), "the refusal is not transient: {refused:?}");
    assert!(refused.1.contains("keys unavailable"), "the refusal does not say the keys are unavailable: {refused:?}");
    assert!(
        src.bao.logins_refused().iter().any(|l| l.starts_with("POST auth/approle/login")),
        "the copy was not refused a second login: {:?}",
        src.bao.log()
    );
    p.kill();
}

/// A copy configured by mistake with the source's place for its record,
/// under a role that cannot reach it — the bench's least policy grants its
/// own mount alone — is refused at boot, by name: it cannot read the record
/// it is told to hold its table to, and it writes nothing there.
#[test]
fn a_copy_configured_with_the_sources_anchor_and_a_role_that_cannot_reach_it_refuses_to_boot() {
    let src = source("wrong-anchor");
    let d = &src.d;
    let before = src.record();
    src.bao.add_approle("engram-bench", "minted-for-the-slot");
    src.bao.grant_only(mock::policy(&copy_policy(&copied_realms_keys(d))));
    let asked = src.bao.log().len();
    let copy = copy_config(d, &approle_section(d, &src.bao, ""), "secret");
    let mut p = Proc::start(&copy, &d.p("bench/data"));
    let status = p.exited();
    assert!(!status.success(), "the copy booted at the source's place");
    assert!(
        p.said.iter().any(|l| l.contains(&format!("{PREFIX}key-table"))),
        "the refusal does not name the record it could not reach: {:?}",
        p.said
    );
    assert_eq!(src.writes_at_the_source(asked), Vec::<String>::new(), "the refused copy wrote at the source's record");
    assert_eq!(src.record(), before);
}
