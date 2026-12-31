#![allow(clippy::disallowed_methods)]
//! `engram-server keystore change-custodian` (P-custodian-migration; L-2058,
//! L-2059): a key table under the built-in keystore moved to OpenBao Transit,
//! and back to a new keystore, with the server stopped. Every row — the
//! tenants', their namespaces' and column keys', the bookmark key's, the
//! audit trail's and the server's own — is rewrapped in one write of the
//! table, each proven to open through the new custodian to the key it was,
//! and the table proven against a copy of itself before the keystore and its
//! unlock material are retired: overwritten with zeros, then removed. A stop
//! at any point leaves a table one of the two configurations serves, and the
//! change run again finishes it. Nothing is written while any check stands
//! in the way: OpenBao down, a server holding the table, a table put back
//! from an older copy, Transit keys or a record another server holds. The
//! data directory's witness of the table is read and never written, so the
//! build that served the table before reads it after.
//!
//! The store is the shipped binary's, started as a deployment starts it —
//! over TLS, its keys generated beside the data directory as a configuration
//! with no `[keys]` has them, as production a loaded server's are — and the
//! ceremony is the shipped binary's too, except where a test stops it at a
//! crash point, which needs it in this process.
//!
//! The case that needs nothing of OpenBao but Transit keys and the key
//! table's record in KV runs against a REAL OpenBao too, when
//! `ENGRAM_TEST_BAO_ADDR` names one (`engram-bao/tests/live_openbao.rs` says
//! what the token needs), as
//! `a_keystore_table_moved_to_openbao_serves_every_answer_it_served_on_a_live_openbao`;
//! otherwise it says SKIP. The rest need the stand-in's knobs — down, a
//! failure at the k-th call, a policy held to a login's token, the request
//! log — which a real OpenBao does not give a test token.

#[path = "../../engram-bao/tests/support/live_bao.rs"]
mod live_bao;
#[path = "../../engram-bao/tests/support/mock.rs"]
mod mock;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_crypto::{Custodian, KeyRow, KeyTable};
use engram_cypher::Value;
use engram_keystore::FileKeyTable;
use engram_test_tls::{Stream, pki};
use live_bao::{Leftovers, LiveBao};
use mock::MockBao;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A test's own directory: the configurations, the secrets they name, and
/// the data directory, its keys beside it as a boot with no `[keys]` makes
/// them (`data.keys`), and its audit trail (`data.audit`).
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-custody-{tag}-{}-{}",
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
    fn data(&self) -> PathBuf {
        self.p("data")
    }
    fn keystore(&self) -> PathBuf {
        self.p("data.keys/keystore")
    }
    fn unlock(&self) -> PathBuf {
        self.p("data.keys/unlock")
    }
    fn table(&self) -> PathBuf {
        self.p("data.keys/keystore.table")
    }
    fn witness(&self) -> PathBuf {
        self.data().join(engram_server::at_rest::KEY_TABLE_WITNESS)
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

/// Accounts: key administrators kate and omar, users alice (realm 7) and bob
/// (realm 8), each able to read and write their realm, and tad, realm 7's own
/// administrator; namespace 1 of each realm.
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
        ("kate", "[]", "[\"key_admin\"]"),
        ("omar", "[]", "[\"key_admin\"]"),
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

// ─── The stand-in, or a live OpenBao ────────────────────────────────────────

/// Where a case runs: the in-process stand-in, or a live OpenBao, whose
/// Transit keys and key-table record the case makes are under a prefix of
/// its own and deleted when it ends, however it ends.
enum Transit {
    StandIn(MockBao),
    Live {
        bao: Box<LiveBao>,
        prefix: String,
        _leftovers: Leftovers,
    },
}

impl Transit {
    fn stand_in() -> Transit {
        Transit::StandIn(MockBao::start(Duration::from_secs(3600)))
    }

    fn live(tag: &str) -> Option<Transit> {
        let bao = live_bao::from_env()?;
        let prefix = format!("engram-live-{}-{tag}-", std::process::id());
        let system = engram_authz::SYSTEM_REALM.0;
        let named = live_bao::per_realm(
            &format!("{prefix}engram-realm-"),
            &[7, 8, system, engram_server::auth::BOOKMARK_KEY_REALM.0, engram_audit::AUDIT_KEY_REALM.0],
            &[(7, 1), (8, 1), (system, engram_authz::AUTHZ_NS.0)],
        );
        let anchor = engram_server::at_rest::key_table_anchor_path(&bao.kv, &format!("{prefix}engram-realm-"));
        let _leftovers = bao.leftovers(&prefix, &named).and_secrets(&[anchor]);
        Some(Transit::Live {
            bao: Box::new(bao),
            prefix,
            _leftovers,
        })
    }

    /// The stand-in, for a case that needs its knobs.
    fn mock(&self) -> &MockBao {
        match self {
            Transit::StandIn(bao) => bao,
            Transit::Live { .. } => panic!("a stand-in case was given a live OpenBao"),
        }
    }

    /// The `[bao]` section that connects a server, and the ceremony, to it.
    fn section(&self, d: &Dir) -> String {
        match self {
            Transit::StandIn(bao) => format!(
                "[bao]\naddress = \"{}\"\n[bao.auth]\nmethod = \"token\"\ntoken = {}\n",
                bao.address(),
                d.secret("bao-token", "root")
            ),
            Transit::Live { bao, .. } => bao.section(),
        }
    }

    /// The prefix the server's Transit keys are named under.
    fn prefix(&self) -> String {
        match self {
            Transit::StandIn(_) => "engram-realm-".into(),
            Transit::Live { prefix, .. } => format!("{prefix}engram-realm-"),
        }
    }

    /// The lines of `[keys]` that name the Transit mount, the prefix and the
    /// record's mount, where they are not the defaults.
    fn keys_lines(&self) -> String {
        match self {
            Transit::StandIn(_) => String::new(),
            Transit::Live { bao, .. } => format!(
                "transit_mount = \"{}\"\ntransit_prefix = \"{}\"\n{}",
                bao.mount,
                self.prefix(),
                bao.anchor_line()
            ),
        }
    }

    /// Whether Transit key `name` is there.
    fn has_key(&self, name: &str) -> bool {
        match self {
            Transit::StandIn(bao) => bao.has_key(name),
            Transit::Live { bao, .. } => bao.has_key(name, "the case's key"),
        }
    }

    /// The key table's generation as its record in OpenBao holds it.
    fn recorded_generation(&self) -> Option<u64> {
        let path = format!("{}key-table", self.prefix());
        let fields = match self {
            Transit::StandIn(bao) => bao.kv(&path),
            Transit::Live { bao, .. } => bao
                .client
                .kv_read_versioned(&bao.kv, &path)
                .expect("the live record reads")
                .fields
                .map(|f| f.into_iter().map(|(k, v)| (k, v.as_str().unwrap_or_default().to_string())).collect()),
        };
        fields.and_then(|f| f.get("generation").and_then(|g| g.parse().ok()))
    }
}

// ─── The configurations, the server and the ceremony ────────────────────────

/// The configuration a deployment like a loaded server's boots with before the
/// change: no `[keys]`, so its keystore and unlock file are generated beside
/// the data directory, and its audit trail beside it too.
fn current_config(d: &Dir) -> PathBuf {
    let path = d.p("conf/current.toml");
    std::fs::write(&path, format!("[auth]\nadmin_step_up = false\n{}\n{}\n", accounts(d), pki().tls_section()))
        .expect("write the configuration");
    path
}

/// The configuration it boots with after the change: the same, with
/// `[keys] custodian = "bao"` over the same key table, `more` in `[keys]`,
/// and the `[bao]` connection.
fn target_config(d: &Dir, t: &Transit, more: &str) -> PathBuf {
    target_config_at(d, "conf/target.toml", &t.section(d), &format!("{}{more}", t.keys_lines()))
}

/// [`target_config`] at `rel`, connected by `bao_section`.
fn target_config_at(d: &Dir, rel: &str, bao_section: &str, keys: &str) -> PathBuf {
    let path = d.p(rel);
    std::fs::write(
        &path,
        format!(
            "[auth]\nadmin_step_up = false\n{}\n{}\n{bao_section}\n[keys]\nkeystore = {}\ncustodian = \"bao\"\n{keys}\n",
            accounts(d),
            pki().tls_section(),
            lit(&d.keystore()),
        ),
    )
    .expect("write the configuration");
    path
}

/// The shipped binary, serving.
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
    /// Read every line the server has written, until it has been quiet for a
    /// moment.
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

/// `keystore change-custodian --to TO` through the shipped binary, from
/// `config` to `target`, over the data directory `data`, `more` after.
fn change_with(config: &Path, target: &Path, to: &str, data: &Path, more: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(["keystore", "change-custodian", "--config"])
        .arg(config)
        .arg("--target-config")
        .arg(target)
        .args(["--to", to, "--data-dir"])
        .arg(data)
        .args(more)
        .stdin(Stdio::null())
        .output()
        .expect("run the binary")
}

/// The same ceremony in this process, where a crash point can stop it: its
/// exit code.
fn change_here(config: &Path, target: &Path, to: &str, data: &Path) -> i32 {
    let args: Vec<String> = [
        "change-custodian",
        "--config",
        &config.display().to_string(),
        "--target-config",
        &target.display().to_string(),
        "--to",
        to,
        "--data-dir",
        &data.display().to_string(),
    ]
    .iter()
    .map(|a| a.to_string())
    .collect();
    engram_server::keystore::command(&args)
}

fn said(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr)
}

/// Every live key row of the table at `table`: its id, and the custodian
/// that wraps it.
fn rows_under(table: &Path) -> BTreeMap<String, String> {
    let table = FileKeyTable::open_read_only(table).expect("the key table");
    let mut out = BTreeMap::new();
    for realm in table.realms().expect("realms") {
        for id in table.keys(realm).expect("keys") {
            if let Some(KeyRow::Live { wrapped, .. }) = table.get(id).expect("row") {
                out.insert(id.to_string(), wrapped.custodian);
            }
        }
    }
    out
}

/// The custodians the table at `table` holds rows under.
fn custodians_of(table: &Path) -> BTreeSet<String> {
    rows_under(table).into_values().collect()
}

fn bytes(at: &Path) -> Option<Vec<u8>> {
    std::fs::read(at).ok()
}

/// The ledger beside the key table at `table`.
fn ledger(table: &Path) -> PathBuf {
    let mut name = table.file_name().expect("a name").to_os_string();
    name.push(".ledger");
    table.with_file_name(name)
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

/// A session of `who` with the server at `addr`, over TLS verified against
/// the harness's authority.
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

/// What a statement answered: its records, and the PULL's summary.
type Answered = (Vec<Vec<Value>>, Vec<Value>);

/// RUN + PULL: the records and the PULL's summary, or the refusal's code and
/// message, the session RESET after it.
fn run_told(sock: &mut Stream, q: &str) -> Result<Answered, (String, String)> {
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
            0x70 => return Ok((rows, f)),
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
    run_told(sock, q).unwrap_or_else(|c| panic!("{q}: {c:?}")).0
}

/// What the server answered: realm 7's people, the salary column encrypted
/// under its column key and read through alice's DECRYPT, realm 7's and 8's
/// kept values.
type Answers = Vec<Vec<Vec<Value>>>;

/// Through the server at `addr`: an encrypted column of realm 7's graph and
/// a value under it, values in realms 7 and 8 — their namespaces 1 — and a
/// bookmark issued for alice's last commit. The bookmark.
fn seed(addr: SocketAddr) -> String {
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
    let mut alice = session(addr, "alice");
    ok(&mut alice, "CREATE (:P {name: 'ann', salary: 'sealed-salary-41'})");
    let (_, summary) = run_told(&mut alice, "CREATE (:Kept {v: 'seven'})").expect("alice's write");
    let bookmark = field_of(&summary, "bookmark");
    assert!(bookmark.starts_with("eg3:"), "the commit named no sealed bookmark: {summary:?}");
    ok(&mut session(addr, "bob"), "CREATE (:Kept {v: 'eight'})");
    bookmark
}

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

/// Whether the server at `addr` takes `bookmark`, issued before, to begin a
/// transaction on.
fn begins_on(addr: SocketAddr, bookmark: &str) -> Result<(), String> {
    let mut alice = session(addr, "alice");
    let bookmarks = map(&[("bookmarks", Value::List(Arc::new(vec![s(bookmark)])))]);
    alice.write_all(&msg(0x11, vec![bookmarks])).expect("begin");
    let (tag, f) = read_one(&mut alice);
    if tag != 0x70 {
        return Err(format!("{} {}", field_of(&f, "code"), field_of(&f, "message")));
    }
    alice.write_all(&msg(0x13, vec![])).expect("rollback");
    let _ = read_one(&mut alice);
    Ok(())
}

/// A store seeded through the shipped binary under the configuration with no
/// `[keys]`, stopped, and what it answered.
struct Seeded {
    d: Dir,
    t: Transit,
    current: PathBuf,
    target: PathBuf,
    answers: Answers,
    bookmark: String,
}

fn seeded(tag: &str, t: Transit) -> Seeded {
    let d = Dir::new(tag);
    let current = current_config(&d);
    let target = target_config(&d, &t, "");
    let mut p = Proc::start(&current, &d.data());
    let addr = p.addr();
    let bookmark = seed(addr);
    let answers = answers(addr);
    p.kill();
    assert!(d.keystore().is_file() && d.unlock().is_file(), "the control: the keystore and its unlock file beside the data");
    assert_eq!(custodians_of(&d.table()), ["keystore".to_string()].into(), "the control: every row under the keystore");
    Seeded {
        d,
        t,
        current,
        target,
        answers,
        bookmark,
    }
}

impl Seeded {
    fn change(&self, to: &str) -> Output {
        let (from, onto) = match to {
            "bao" => (&self.current, &self.target),
            _ => (&self.target, &self.current),
        };
        change_with(from, onto, to, &self.d.data(), &[])
    }

    /// A boot under `config`: what it answers, and what it said.
    fn served(&self, config: &Path) -> (Answers, Vec<String>) {
        let mut p = Proc::start(config, &self.d.data());
        let addr = p.addr();
        let answered = answers(addr);
        p.settle();
        let said = p.said.clone();
        p.kill();
        (answered, said)
    }
}

/// A boot's lines that say its key table was found restored, or a realm left
/// without its custodian: none of them belongs to the boot after a change.
fn restored_or_unserved(said: &[String]) -> Vec<&String> {
    said.iter()
        .filter(|l| {
            l.contains("restored from an older copy")
                || l.contains("older than the last one")
                || l.contains("treated as a restored table")
                || l.contains("not configured")
                || l.contains("offline")
        })
        .collect()
}

// ─── L-2058: the way to OpenBao ─────────────────────────────────────────────

/// A store whose keys the keystore beside its data directory holds — the
/// layout of a configuration with no `[keys]` — moved to OpenBao by the
/// ceremony, serves under `custodian = "bao"` every answer it served: two
/// realms' values in their namespaces, a column encrypted under its own key
/// and read through a DECRYPT grant, and a bookmark issued before the move.
/// Every row of the table is OpenBao's, the keystore and its unlock file are
/// gone, and the boot after finds nothing restored and no realm unserved.
#[test]
fn a_keystore_table_moved_to_openbao_serves_every_answer_it_served() {
    moved_serves_every_answer(seeded("moved", Transit::stand_in()));
}

#[test]
fn a_keystore_table_moved_to_openbao_serves_every_answer_it_served_on_a_live_openbao() {
    if let Some(t) = Transit::live("moved") {
        moved_serves_every_answer(seeded("moved-live", t));
    }
}

fn moved_serves_every_answer(s: Seeded) {
    let rows = rows_under(&s.d.table()).len();
    let out = s.change("bao");
    let told = said(&out);
    // What the operator reads.
    eprintln!("{told}");
    assert!(out.status.success(), "the change was refused: {told}");
    assert!(told.contains(&format!("moved {rows} key row(s)")), "the change did not say what it moved: {told}");
    assert!(told.contains("proved: each of the"), "the change did not say what it proved: {told}");
    assert!(told.contains("is recorded at OpenBao "), "the change did not say where the generation is recorded: {told}");
    assert!(told.contains("retired"), "the change did not say what it retired: {told}");
    assert_eq!(custodians_of(&s.d.table()), ["bao".to_string()].into(), "a row was left under the keystore");
    assert!(!s.d.keystore().exists() && !s.d.unlock().exists(), "the keystore or its unlock file was left: {told}");
    let prefix = s.t.prefix();
    for key in [format!("{prefix}7"), format!("{prefix}8"), format!("{prefix}7-ns-1"), format!("{prefix}0")] {
        assert!(s.t.has_key(&key), "no Transit key {key} wraps the rows it should");
        assert!(told.contains(&key), "the change did not name the Transit key {key}: {told}");
    }

    let mut p = Proc::start(&s.target, &s.d.data());
    let addr = p.addr();
    assert_eq!(answers(addr), s.answers, "the moved store does not answer as it did");
    begins_on(addr, &s.bookmark).unwrap_or_else(|e| panic!("a bookmark issued before the change was refused after it: {e}"));
    let mut alice = session(addr, "alice");
    ok(&mut alice, "CREATE (:Kept {v: 'after the change'})");
    p.settle();
    let wrong = restored_or_unserved(&p.said);
    assert!(wrong.is_empty(), "the boot after the change: {wrong:?}");
}

/// The keystore and its unlock file are overwritten with zeros, synced, and
/// only then removed: a second name of each file — a hard link, made before
/// the change — reads zeros after it, the length it was. And a copy of each
/// taken before the change, opened with each other, opens none of the live
/// table's rows: they are OpenBao's now. (A copy of the keystore, the unlock
/// material and the table taken together before the change still opens the
/// table as it was: the ceremony says so, and the book says to destroy such
/// copies.)
#[test]
fn the_retired_keystore_and_unlock_are_zeroed_before_they_are_removed_and_open_nothing() {
    let s = seeded("zeroed", Transit::stand_in());
    std::fs::create_dir_all(s.d.p("links")).expect("dir");
    let linked = [(s.d.keystore(), s.d.p("links/keystore")), (s.d.unlock(), s.d.p("links/unlock"))];
    let mut lengths = Vec::new();
    for (file, link) in &linked {
        std::fs::hard_link(file, link).expect("a second name of the file");
        lengths.push(std::fs::metadata(file).expect("the file").len());
    }
    let copied = (s.d.p("links/keystore-copy"), s.d.p("links/unlock-copy"));
    owner_only_copy(&s.d.keystore(), &copied.0);
    owner_only_copy(&s.d.unlock(), &copied.1);
    let mut before = Vec::new();
    let table = FileKeyTable::open_read_only(&s.d.table()).expect("the key table");
    for realm in table.realms().expect("realms") {
        for id in table.keys(realm).expect("keys") {
            if let Some(KeyRow::Live { wrapped, .. }) = table.get(id).expect("row") {
                before.push((id, wrapped));
            }
        }
    }
    drop(table);

    let out = s.change("bao");
    assert!(out.status.success(), "{}", said(&out));
    for ((file, link), len) in linked.iter().zip(lengths) {
        assert!(!file.exists(), "{} was not removed", file.display());
        let held = std::fs::read(link).expect("the second name still reads");
        assert_eq!(held.len() as u64, len, "{} was truncated rather than overwritten", file.display());
        assert!(held.iter().all(|b| *b == 0), "{} was removed without being overwritten with zeros", file.display());
    }

    let ks = engram_keystore::Keystore::open(&copied.0, &engram_keystore::UnlockSource::File(copied.1.clone()), None)
        .expect("the copy of the keystore opens with the copy of its unlock file");
    let custodian = ks.custodian(Arc::new(engram_crypto::SystemKeyRng::new()));
    let table = FileKeyTable::open_read_only(&s.d.table()).expect("the key table");
    for (id, wrapped) in &before {
        assert!(custodian.unwrap(*id, wrapped).is_ok(), "THE CONTROL: the copy does not open {id} as it was before the change");
    }
    let mut tried = 0;
    for realm in table.realms().expect("realms") {
        for id in table.keys(realm).expect("keys") {
            if let Some(KeyRow::Live { wrapped, .. }) = table.get(id).expect("row") {
                tried += 1;
                assert!(custodian.unwrap(id, &wrapped).is_err(), "the retired keystore opened {id} of the live table");
                let mut as_keystore = wrapped.clone();
                as_keystore.custodian = "keystore".into();
                assert!(custodian.unwrap(id, &as_keystore).is_err(), "the retired keystore opened {id}'s wrapping");
            }
        }
    }
    assert!(tried > 5, "the control: the table's rows were tried ({tried})");
}

/// A copy of `from` at `to`, readable by its owner only, as unlock material
/// must be.
fn owner_only_copy(from: &Path, to: &Path) {
    let bytes = std::fs::read(from).expect("the material");
    let mut f = engram_keystore::create_owner_only(to).expect("a copy");
    f.write_all(&bytes).expect("write the copy");
}

/// A file made read-only, made writable again by its owner alone when this
/// is dropped, so the test's directory can be removed.
struct ReadOnly(PathBuf);

impl ReadOnly {
    fn set(p: &Path) -> ReadOnly {
        let mut perm = std::fs::metadata(p).expect("the file").permissions();
        perm.set_readonly(true);
        std::fs::set_permissions(p, perm).expect("made read-only");
        ReadOnly(p.to_path_buf())
    }
}

impl Drop for ReadOnly {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o600));
        }
        #[cfg(not(unix))]
        if let Ok(m) = std::fs::metadata(&self.0) {
            let mut perm = m.permissions();
            // Not Unix: the read-only attribute alone, no one else's access.
            #[allow(clippy::permissions_set_readonly_false)]
            perm.set_readonly(false);
            let _ = std::fs::set_permissions(&self.0, perm);
        }
    }
}

/// A file no write of this process reaches, whatever it does to the file's
/// own permissions — as a Kubernetes Secret's read-only mount keeps unlock
/// material from the pod it is mounted in: on Windows, an entry in the file's
/// access list that denies everyone its data, its appending and its
/// attributes — not `(W)`, which denies the synchronizing every read asks
/// for too — so clearing its read-only attribute is refused as well; removed
/// again when this is dropped. `None` where this test cannot make one: on
/// Unix that takes another user's file or a read-only mount, which a test
/// run as one user makes neither of, so there the path is never read.
#[cfg_attr(not(windows), allow(dead_code))]
struct Unwritable(PathBuf);

impl Unwritable {
    fn set(p: &Path) -> Option<Unwritable> {
        #[cfg(windows)]
        {
            let denied = Command::new("icacls").arg(p).args(["/deny", "*S-1-1-0:(WD,AD,WA,WEA)"]).output();
            denied.is_ok_and(|o| o.status.success()).then(|| Unwritable(p.to_path_buf()))
        }
        #[cfg(not(windows))]
        {
            let _ = p;
            None
        }
    }
}

impl Drop for Unwritable {
    fn drop(&mut self) {
        #[cfg(windows)]
        let _ = Command::new("icacls").arg(&self.0).args(["/remove:d", "*S-1-1-0"]).output();
    }
}

/// An unlock file only marked read-only — mode 0400, or Windows's read-only
/// attribute, as an operator may leave unlock material — is still its
/// owner's to write: the change, run as its owner, makes it writable and
/// retires it as it retires the rest, overwritten with zeros — a second name
/// of it, made before, reads zeros, the length it was — and then removed. Left
/// whole, it would open a copy of the keystore kept apart from it, as `keystore
/// init` says to keep one, and with it every key, the stable and namespace
/// keys among them, which never rotate.
#[test]
fn an_unlock_file_marked_read_only_is_zeroed_and_removed_with_the_rest() {
    let s = seeded("read-only-unlock", Transit::stand_in());
    let unlock = s.d.unlock();
    std::fs::create_dir_all(s.d.p("links")).expect("dir");
    let link = s.d.p("links/unlock");
    std::fs::hard_link(&unlock, &link).expect("a second name of the unlock file");
    let len = std::fs::metadata(&unlock).expect("the unlock file").len();
    let _writable_again = ReadOnly::set(&unlock);
    let out = s.change("bao");
    let told = said(&out);
    assert!(out.status.success(), "{told}");
    assert_eq!(custodians_of(&s.d.table()), ["bao".to_string()].into(), "{told}");
    assert!(!unlock.exists(), "an unlock file only marked read-only, which its owner may write, was left: {told}");
    assert!(!told.contains("remove it from where it is kept"), "the change left the unlock file to its owner: {told}");
    let held = std::fs::read(&link).expect("the second name still reads");
    assert_eq!(held.len() as u64, len, "the unlock file was truncated rather than overwritten");
    assert!(held.iter().all(|b| *b == 0), "the unlock file marked read-only was removed without being overwritten with zeros");
}

/// The keystore's unlock file kept where the change cannot write it — as
/// unlock material on a read-only mount of its own, a Kubernetes Secret's,
/// is — does not keep the change from finishing: the table is moved and
/// proven, the keystore and the copy kept for the proof are retired, and the
/// change says the unlock file opens nothing now and is its owner's to
/// remove where it is kept; the file is left as it was. Run again, it finds
/// nothing more it can do, says so again, and writes nothing.
#[test]
fn an_unlock_file_the_change_cannot_overwrite_is_left_to_its_owner_and_the_change_finishes() {
    let s = seeded("unwritable-unlock", Transit::stand_in());
    let unlock = s.d.unlock();
    let material = bytes(&unlock).expect("the unlock file");
    let Some(_writable_again) = Unwritable::set(&unlock) else {
        eprintln!("SKIP: a file this process cannot write takes another user's file or a read-only mount here");
        return;
    };
    if std::fs::OpenOptions::new().write(true).open(&unlock).is_ok() {
        eprintln!("SKIP: this process writes a file denied to it, so nothing keeps the change from it");
        return;
    }
    let out = s.change("bao");
    let told = said(&out);
    assert!(out.status.success(), "an unlock file the change cannot overwrite kept it from finishing: {told}");
    assert_eq!(custodians_of(&s.d.table()), ["bao".to_string()].into(), "{told}");
    assert!(!s.d.keystore().exists(), "the keystore was not retired: {told}");
    assert!(!copy_kept(&s).exists(), "the copy kept for the proof was not retired: {told}");
    assert_eq!(bytes(&unlock), Some(material), "the control: the unlock file is where the change could not write it, as it was");
    let slashed = |p: &str| p.replace('\\', "/");
    let named = |told: &str| {
        slashed(told).contains(&slashed(&unlock.display().to_string())) && told.contains("remove it from where it is kept")
    };
    assert!(named(&told), "the change did not say the unlock file is its owner's to remove: {told}");

    let files = [s.d.table(), ledger(&s.d.table()), s.d.witness(), s.d.p("data.audit/audit.wal")];
    let before: Vec<_> = files.iter().map(|f| bytes(f)).collect();
    let out = s.change("bao");
    let told = said(&out);
    assert!(out.status.success(), "the change run again was refused: {told}");
    assert!(named(&told), "the change run again did not say the unlock file is its owner's to remove: {told}");
    assert_eq!(files.iter().map(|f| bytes(f)).collect::<Vec<_>>(), before, "the change run again wrote a file");
    let (answered, _) = s.served(&s.target);
    assert_eq!(answered, s.answers);
}

/// The moved table's generation is what its record in OpenBao holds, at
/// `<anchor_mount>/data/<transit_prefix>key-table`, written there with
/// check-and-set from the table's first write under the change on: the boot
/// after finds the table at its record — not behind it, not removed, not
/// moved — and treats nothing as restored.
#[test]
fn the_moved_tables_generation_is_recorded_at_its_anchor_and_the_next_boot_is_not_restored() {
    let s = seeded("anchored", Transit::stand_in());
    assert_eq!(s.t.recorded_generation(), None, "the control: nothing recorded before the change");
    let out = s.change("bao");
    assert!(out.status.success(), "{}", said(&out));
    let generation = FileKeyTable::open_read_only(&s.d.table()).expect("the key table").generation();
    assert_eq!(s.t.recorded_generation(), Some(generation), "the record does not hold the moved table's generation");
    let (answered, told) = s.served(&s.target);
    assert_eq!(answered, s.answers);
    let wrong = restored_or_unserved(&told);
    assert!(wrong.is_empty(), "the boot after the change took the table for a restored one: {wrong:?}");
}

/// The change reads the data directory's witness of the key table and
/// writes none: the witness the build that served the table before wrote is
/// left byte for byte, so that build reads the directory after the change
/// (the release candidate reads only witness formats it knows). The next
/// start finds it current — no restore, no copy, no move — and writes it.
#[test]
fn the_custodian_change_writes_no_witness_and_the_next_boot_finds_it_current() {
    let s = seeded("witness", Transit::stand_in());
    let before = bytes(&s.d.witness()).expect("the control: the boot wrote the witness");
    let out = s.change("bao");
    assert!(out.status.success(), "the change was refused: {}", said(&out));
    assert_eq!(bytes(&s.d.witness()), Some(before.clone()), "the change wrote the data directory's witness");
    let (answered, told) = s.served(&s.target);
    assert_eq!(answered, s.answers);
    let found: Vec<&String> = told
        .iter()
        .filter(|l| l.contains(engram_server::at_rest::KEY_TABLE_WITNESS) || l.contains("restored"))
        .collect();
    assert!(found.is_empty(), "the boot after the change did not find the witness current: {found:?}");
}

// ─── Stops ──────────────────────────────────────────────────────────────────

/// Where a run of the change is stopped.
#[derive(Debug, Clone, Copy)]
enum Stop {
    /// At a crash point: the process killed there.
    At(&'static str),
    /// OpenBao answering no more from its `n`-th Transit encrypt on.
    EncryptsUntil(u64),
    /// OpenBao answering no more from its `n`-th Transit decrypt on.
    DecryptsUntil(u64),
}

/// The change toward `to` — from the configuration `from` to `onto` — run in
/// this process over the seeded store, and stopped at `stop`.
fn stop_change(s: &Seeded, stop: Stop, from: &Path, onto: &Path, to: &str) {
    let data = s.d.data();
    match stop {
        Stop::At(point) => {
            let ran = engram_observe::with_crash_at(point, || change_here(from, onto, to, &data));
            assert!(ran.is_err(), "{stop:?}: the change was not stopped there (it exited {:?})", ran.ok());
        }
        Stop::EncryptsUntil(n) | Stop::DecryptsUntil(n) => {
            let bao = s.t.mock();
            let prefix = if matches!(stop, Stop::EncryptsUntil(_)) { "POST transit/encrypt/" } else { "POST transit/decrypt/" };
            bao.answer_unavailable_from(prefix, n);
            let code = change_here(from, onto, to, &data);
            assert_eq!(code, 1, "{stop:?}: the change was not refused when OpenBao stopped answering");
            bao.answer_unavailable_from("never", u64::MAX);
            bao.set_down(false);
        }
    }
}

/// The copy of the key table the change keeps from before its switch.
fn copy_kept(s: &Seeded) -> PathBuf {
    s.d.p("data.keys/keystore.table.before-custodian-change")
}

/// The change stopped at `stop`, then: the table wholly under one custodian,
/// and the configuration that names it serving every answer; the change run
/// again finishes it, and the configuration that names OpenBao serves every
/// answer, the keystore and its unlock file gone.
fn stopped_and_run_again(tag: &str, stop: Stop) {
    let s = seeded(tag, Transit::stand_in());
    stop_change(&s, stop, &s.current, &s.target, "bao");
    let under = custodians_of(&s.d.table());
    assert_eq!(under.len(), 1, "{stop:?}: the stop left rows under more than one custodian: {under:?}");
    let serves = if under.contains("keystore") {
        assert!(s.d.keystore().is_file() && s.d.unlock().is_file(), "{stop:?}: the keystore was retired while it held the table");
        &s.current
    } else {
        &s.target
    };
    let (answered, told) = s.served(serves);
    assert_eq!(answered, s.answers, "{stop:?}: the configuration that names the table's custodian does not serve it");
    let wrong: Vec<&String> = told.iter().filter(|l| l.contains("not configured") || l.contains("offline")).collect();
    assert!(wrong.is_empty(), "{stop:?}: {wrong:?}");

    let out = s.change("bao");
    assert!(out.status.success(), "{stop:?}: the change run again did not finish it: {}", said(&out));
    assert_eq!(custodians_of(&s.d.table()), ["bao".to_string()].into(), "{stop:?}");
    assert!(!s.d.keystore().exists() && !s.d.unlock().exists(), "{stop:?}: the run again left the keystore");
    assert!(!copy_kept(&s).exists(), "{stop:?}: the run again left the copy kept for the proof");
    // The change's end on the trail once: a run again after a stop that came
    // once it was recorded — while the copy kept for the proof, or the
    // keystore, was being retired — retires what is left and records nothing.
    let ended: Vec<String> = key_events(&s)
        .into_iter()
        .filter(|e| e.starts_with("change custodian to bao") && !e.ends_with(" begun"))
        .collect();
    assert_eq!(ended.len(), 1, "{stop:?}: the change's end was recorded other than once: {ended:?}");
    let (answered, _) = s.served(&s.target);
    assert_eq!(answered, s.answers, "{stop:?}: the finished change does not serve every answer");
}

/// A change stopped at any of its points — a write of the key table in its
/// first steps, after its record in OpenBao is taken, after every row is
/// rewrapped and none written, after the switch, while the keystore is being
/// retired — leaves a table wholly under one custodian, which the
/// configuration that names it serves, never neither; run again, it finishes.
#[test]
fn a_custodian_change_stopped_at_any_point_leaves_a_table_one_configuration_serves() {
    for (i, point) in [
        "keytable.between_write_and_publish",
        "keytable.between_table_and_ledger",
        "admin.custodian_change_between_anchoring_and_the_switch",
        "bao.between_encrypt_and_return",
        "keyring.between_custodian_change_rewrap_and_write",
        "admin.custodian_change_between_zeroing_a_file_and_removing_it",
        "admin.custodian_change_between_retiring_the_keystore_and_its_unlock",
    ]
    .into_iter()
    .enumerate()
    {
        stopped_and_run_again(&format!("stop-{i}"), Stop::At(point));
    }
}

/// OpenBao stopping part way through the change — at its first wrap, at one
/// in the middle, at its last — leaves the table under the keystore as it
/// was, which the configuration that names it serves; so does one that stops
/// at the proof after the switch, leaving the table under OpenBao, which the
/// configuration that names it serves. Run again, each finishes.
#[test]
fn a_custodian_change_whose_openbao_stops_at_any_wrap_leaves_a_table_one_configuration_serves() {
    let rows = {
        let s = seeded("count", Transit::stand_in());
        rows_under(&s.d.table()).len() as u64
    };
    for (i, n) in [1, rows / 2, rows].into_iter().enumerate() {
        stopped_and_run_again(&format!("wrap-{i}"), Stop::EncryptsUntil(n));
    }
    // Each row is unwrapped again through OpenBao before the write; the
    // proof's first decrypt is the one after them.
    stopped_and_run_again("proof", Stop::DecryptsUntil(rows + 1));
}

/// A change stopped part way through zeroing the copy kept for the proof —
/// killed, out of memory, or past its Job's deadline — had begun retiring,
/// however large the copy: a table of a thousand realms more is several
/// writes of zeros long, and a stop after the first leaves the copy's first
/// 64 KiB zeroed and the rest of it not. The run again retires what is left
/// and records the change's end no second time.
#[test]
fn a_custodian_change_stopped_part_way_through_zeroing_its_copy_records_its_end_once() {
    let s = seeded("zeroing-part-way", Transit::stand_in());
    more_realms(&s, 1000);
    s.t.mock().keep_alive(true);
    stop_change(&s, Stop::At("admin.custodian_change_between_zeroing_a_file_and_removing_it"), &s.current, &s.target, "bao");
    let copy = copy_kept(&s);
    let zeroed = bytes(&copy).expect("the control: the copy, zeroed and not yet removed");
    let chunk = 64 * 1024;
    assert!(zeroed.len() > 2 * chunk, "the control: a copy longer than two writes of zeros ({} bytes)", zeroed.len());
    assert!(zeroed.iter().all(|b| *b == 0), "the control: the stop came once the copy was zeroed");
    // The copy as a stop after the first write of zeros leaves it: what
    // follows that write not yet overwritten.
    let mut part_way = zeroed;
    for b in &mut part_way[chunk..] {
        *b = 0xA5;
    }
    std::fs::write(&copy, &part_way).expect("the copy as a stop part way through its zeroing leaves it");
    assert!(s.d.keystore().is_file() && s.d.unlock().is_file(), "the control: the copy is retired first");

    let out = s.change("bao");
    let told = said(&out);
    assert!(out.status.success(), "the change run again was refused: {told}");
    assert!(!copy.exists() && !s.d.keystore().exists() && !s.d.unlock().exists(), "the run again left something to retire: {told}");
    let ended: Vec<String> = key_events(&s)
        .into_iter()
        .filter(|e| e.starts_with("change custodian to bao") && !e.ends_with(" begun"))
        .collect();
    assert_eq!(ended.len(), 1, "the change's end was recorded other than once: {ended:?}");
}

/// A change stopped after its switch — every row OpenBao's, the change not
/// yet recorded, the keystore not yet retired — is finished by the change run
/// again: it proves every row opens through OpenBao, records the change with
/// the rows OpenBao now holds, and retires the keystore, its unlock file and
/// the copy kept for the proof.
#[test]
fn a_custodian_change_stopped_after_its_switch_finishes_when_run_again() {
    let s = seeded("after-switch", Transit::stand_in());
    let rows = rows_under(&s.d.table()).len();
    let ran = engram_observe::with_crash_at("admin.custodian_change_between_the_switch_and_its_record", || {
        change_here(&s.current, &s.target, "bao", &s.d.data())
    });
    assert!(ran.is_err(), "the change was not stopped after its switch");
    assert_eq!(custodians_of(&s.d.table()), ["bao".to_string()].into(), "the switch was not made");
    assert!(s.d.keystore().is_file() && s.d.unlock().is_file(), "the keystore was retired before the change was proven");
    let out = s.change("bao");
    let told = said(&out);
    assert!(out.status.success(), "{told}");
    assert!(told.contains("proved: each of the") && told.contains("retired"), "{told}");
    assert!(told.contains(&format!("for the {rows} key row(s) OpenBao holds")), "the run again did not count the rows it finished: {told}");
    assert!(!s.d.keystore().exists() && !s.d.unlock().exists(), "{told}");
    let events = key_events(&s);
    let finished = format!("change custodian to bao finished: {rows} key row(s) under bao");
    assert!(events.contains(&finished), "the run again did not record the change with its rows ({finished:?}): {events:?}");
    let (answered, _) = s.served(&s.target);
    assert_eq!(answered, s.answers);
}

/// Through the server booted under `config` after a stop: realm 7's keys
/// rotated — what the change says to do next — and a value written under its
/// new generation, so the key table holds a key the copy kept from before
/// the switch does not. What it answers after.
fn served_making_keys(s: &Seeded, config: &Path) -> Answers {
    let mut p = Proc::start(config, &s.d.data());
    let addr = p.addr();
    ok(&mut session(addr, "kate"), "ROTATE KEYS FOR REALM 7");
    ok(&mut session(addr, "alice"), "CREATE (:Kept {v: 'after the stop'})");
    let written = answers(addr);
    p.kill();
    let held: BTreeSet<String> = rows_under(&s.d.table()).into_keys().collect();
    let kept: BTreeSet<String> = rows_under(&copy_kept(s)).into_keys().collect();
    assert!(!held.is_subset(&kept), "the control: the server made no key the copy kept before the switch lacks");
    written
}

/// A change stopped after its switch, and the server then served under the
/// configuration that serves the table — the one the stop's own message
/// names — and made to make keys: a rotation, as the change says to do next,
/// and a write under it. The change run again finishes it all the same: it
/// proves the table by opening every row through the custodian it moved to,
/// not against the copy kept before the switch, which holds none of the keys
/// made since; it records the change with the rows that custodian holds, and
/// retires what is left. Stopped at the change's record, and at its proof.
#[test]
fn a_custodian_change_stopped_after_its_switch_finishes_when_run_again_after_the_server_made_keys() {
    for (i, at_proof) in [false, true].into_iter().enumerate() {
        let s = seeded(&format!("made-keys-{i}"), Transit::stand_in());
        let stop = if at_proof {
            // Each row is unwrapped again through OpenBao before the write;
            // the proof's first decrypt is the one after them.
            Stop::DecryptsUntil(rows_under(&s.d.table()).len() as u64 + 1)
        } else {
            Stop::At("admin.custodian_change_between_the_switch_and_its_record")
        };
        stop_change(&s, stop, &s.current, &s.target, "bao");
        assert_eq!(custodians_of(&s.d.table()), ["bao".to_string()].into(), "{stop:?}: the switch was not made");
        assert!(s.d.keystore().is_file() && copy_kept(&s).is_file(), "{stop:?}: the control: the keystore and the copy are left");
        let written = served_making_keys(&s, &s.target);

        let out = s.change("bao");
        let told = said(&out);
        assert!(out.status.success(), "{stop:?}: the change run again after the server made keys did not finish it: {told}");
        assert!(!s.d.keystore().exists() && !s.d.unlock().exists(), "{stop:?}: the keystore was left: {told}");
        assert!(!copy_kept(&s).exists(), "{stop:?}: the copy kept for the proof was left: {told}");
        let rows = rows_under(&s.d.table()).len();
        let finished = format!("change custodian to bao finished: {rows} key row(s) under bao");
        let events = key_events(&s);
        assert!(events.contains(&finished), "{stop:?}: the change was not recorded ({finished:?}): {events:?}");
        let (answered, _) = s.served(&s.target);
        assert_eq!(answered, written, "{stop:?}: the finished change does not serve what was written after the stop");
    }
}

/// Where the change is stopped after its switch, before its record.
const SWITCHED: &str = "admin.custodian_change_between_the_switch_and_its_record";

/// A change run again after its switch that finds its table put back from an
/// older copy — here alone, behind its ledger — refuses it by name, and names
/// the configuration that serves the table now: the one given with
/// `--target-config`, whose custodian the rows are under, never the one given
/// with `--config`, under which every realm would come up unserved. A start
/// under the configuration it names moves the realms to fresh keys, and the
/// change run again after it finishes.
#[test]
fn the_custodian_change_run_again_after_its_switch_names_the_configuration_that_serves_the_table() {
    let s = seeded("remedy-to-bao", Transit::stand_in());
    stop_change(&s, Stop::At(SWITCHED), &s.current, &s.target, "bao");
    let old = bytes(&s.d.table()).expect("the table");
    started_and_stopped(&s, &s.target);
    std::fs::write(s.d.table(), &old).expect("put the table back alone");
    refused_naming_what_serves_it(&s, "bao", &s.target);
}

/// The server started under `config` and stopped, having served nothing: a
/// start writes the key table — its witness in the data directory, the
/// streams it reserves — and makes no key, so a copy of the table from
/// before it is behind the table's ledger and its witness, and opens every
/// value the store holds.
fn started_and_stopped(s: &Seeded, config: &Path) {
    let generation = || FileKeyTable::open_read_only(&s.d.table()).expect("the key table").generation();
    let before = generation();
    let mut p = Proc::start(config, &s.d.data());
    p.addr();
    p.settle();
    p.kill();
    assert!(generation() > before, "the control: the start did not write the key table");
}

/// [`the_custodian_change_run_again_after_its_switch_names_the_configuration_that_serves_the_table`],
/// the way back: the table put back with its ledger after the switch, the
/// data directory's witness ahead of both, is refused by the check of the
/// witness after the switch, which names the configuration given with
/// `--target-config` — the keystore's — as the one to start.
#[test]
fn the_way_back_run_again_after_its_switch_names_the_configuration_that_serves_the_table() {
    let s = moved_to_openbao("remedy-to-keystore");
    stop_change(&s, Stop::At(SWITCHED), &s.target, &s.current, "keystore");
    let (table, led) = (s.d.table(), ledger(&s.d.table()));
    let old = (bytes(&table).expect("the table"), bytes(&led).expect("its ledger"));
    started_and_stopped(&s, &s.current);
    std::fs::write(&table, &old.0).expect("put the table back");
    std::fs::write(&led, &old.1).expect("put its ledger back");
    refused_naming_what_serves_it(&s, "keystore", &s.current);
}

/// The change toward `to` run again over a table put back after its switch:
/// refused, naming `--target-config`, which `serves` is; then `serves` booted
/// and stopped, and the change run again finishes.
fn refused_naming_what_serves_it(s: &Seeded, to: &str, serves: &Path) {
    let out = s.change(to);
    let told = said(&out);
    assert_eq!(out.status.code(), Some(1), "{to}: the change ran over a table put back after its switch: {told}");
    assert!(
        told.contains("given with --target-config") && !told.contains("given with --config"),
        "{to}: the refusal does not name the configuration that serves the table after the switch: {told}"
    );
    let custodian = if to == "bao" { "bao" } else { "keystore" };
    assert_eq!(custodians_of(&s.d.table()), [custodian.to_string()].into(), "{to}: {told}");
    let mut p = Proc::start(serves, &s.d.data());
    p.addr();
    p.settle();
    p.kill();
    let out = s.change(to);
    assert!(out.status.success(), "{to}: the change run again after a start under the configuration it named: {}", said(&out));
    assert!(!copy_kept(s).exists(), "{to}: the copy kept for the proof was left");
}

/// A change run again after its switch checks the table's record in OpenBao
/// before it writes anything, as a run before the switch does: a target
/// naming a place the table never wrote — another KV mount, where nothing is
/// recorded — or a prefix whose record another server's table holds is
/// refused by name, with the key table, its ledger, its record and the record
/// at the other place as they were, and nothing retired. Held to the wrong
/// place first, the table would have its every fence closed, or another
/// server's record would be written over with this table's generation. The
/// run again with the right target then finishes.
#[test]
fn the_custodian_change_run_again_after_its_switch_checks_its_record_before_it_writes() {
    for (case, why) in [("mount", "a place the table never wrote"), ("prefix", "holds a key table's generation")] {
        let s = seeded(&format!("after-switch-{case}"), Transit::stand_in());
        stop_change(&s, Stop::At(SWITCHED), &s.current, &s.target, "bao");
        assert_eq!(custodians_of(&s.d.table()), ["bao".to_string()].into(), "{case}: the switch was not made");
        let bao = s.t.mock();
        let section = s.t.section(&s.d);
        // The target naming the wrong place, and that place's KV mount and path.
        let (wrong, other) = match case {
            "mount" => {
                bao.mount_kv("other-kv");
                let wrong = target_config_at(&s.d, "conf/other-kv.toml", &section, "anchor_mount = \"other-kv\"\n");
                (wrong, ("other-kv", "engram-realm-key-table"))
            }
            _ => {
                // Another server's table, at a generation this one has passed.
                bao.put_kv("other-realm-key-table", &[("generation", "1")]);
                let wrong = target_config_at(&s.d, "conf/other-prefix.toml", &section, "transit_prefix = \"other-realm-\"\n");
                (wrong, ("secret", "other-realm-key-table"))
            }
        };
        let theirs = || bao.kv_at(other.0, other.1);
        let files = [s.d.table(), ledger(&s.d.table()), s.d.witness(), s.d.keystore(), copy_kept(&s)];
        let before: Vec<_> = files.iter().map(|f| bytes(f)).collect();
        let (ours, theirs_before) = (bao.kv("engram-realm-key-table"), theirs());
        assert!(ours.is_some(), "{case}: the control: the switch recorded the table's generation");
        let out = change_with(&s.current, &wrong, "bao", &s.d.data(), &[]);
        let told = said(&out);
        assert_eq!(out.status.code(), Some(1), "{case}: the run again ran with a target naming the wrong place: {told}");
        assert!(told.contains(why), "{case}: the refusal does not say why: {told}");
        assert_eq!(files.iter().map(|f| bytes(f)).collect::<Vec<_>>(), before, "{case}: the refused run again wrote a file");
        assert_eq!(bao.kv("engram-realm-key-table"), ours, "{case}: the refused run again moved the table's record");
        assert_eq!(theirs(), theirs_before, "{case}: the refused run again wrote at the other place");
        let out = s.change("bao");
        assert!(out.status.success(), "{case}: the run again with the right target: {}", said(&out));
        assert!(!s.d.keystore().exists() && !copy_kept(&s).exists(), "{case}: {}", said(&out));
    }
}

/// The change run again after it finished finds nothing to move and nothing
/// to retire, says so, and changes nothing: not the key table, its ledger,
/// the witness or the audit trail, and it asks OpenBao for no Transit key and
/// writes no record there.
#[test]
fn the_custodian_change_run_again_after_it_finished_changes_nothing() {
    let s = seeded("again", Transit::stand_in());
    let out = s.change("bao");
    assert!(out.status.success(), "{}", said(&out));
    let files = [s.d.table(), ledger(&s.d.table()), s.d.witness(), s.d.p("data.audit/audit.wal")];
    let before: Vec<_> = files.iter().map(|f| bytes(f)).collect();
    let asked = s.t.mock().log().len();
    let out = s.change("bao");
    let told = said(&out);
    assert!(out.status.success(), "the change run again after it finished was refused: {told}");
    assert!(told.contains("Nothing was done"), "{told}");
    assert_eq!(files.iter().map(|f| bytes(f)).collect::<Vec<_>>(), before, "the change run again wrote a file");
    let since: Vec<String> = s.t.mock().log()[asked..].to_vec();
    assert!(
        !since.iter().any(|l| l.contains("transit/") || (l.starts_with("POST") && l.contains("/data/"))),
        "the change run again asked OpenBao for more than its login: {since:?}"
    );
}

// ─── Refusals ───────────────────────────────────────────────────────────────

/// While a server holds the key table the change is refused by name, and
/// nothing is written: its rows stay the keystore's, which the server keeps
/// serving.
#[test]
fn the_custodian_change_is_refused_while_a_server_holds_the_table() {
    let s = seeded("held", Transit::stand_in());
    let mut p = Proc::start(&s.current, &s.d.data());
    let addr = p.addr();
    let out = s.change("bao");
    let told = said(&out);
    assert_eq!(out.status.code(), Some(1), "the change ran while a server held the table: {told}");
    assert!(told.contains("stop the server first"), "the refusal does not say why: {told}");
    assert_eq!(custodians_of(&s.d.table()), ["keystore".to_string()].into());
    assert!(s.t.mock().keys().is_empty(), "a refused change made Transit keys: {:?}", s.t.mock().keys());
    assert_eq!(answers(addr), s.answers, "the server stopped serving");
    p.kill();
}

/// With OpenBao down the change is refused before anything is written: the
/// key table, its ledger and the data directory's witness are byte for byte
/// what they were, the keystore and its unlock file are there, and no
/// Transit key was made.
#[test]
fn the_custodian_change_is_refused_with_openbao_down_and_writes_nothing() {
    let s = seeded("down", Transit::stand_in());
    let files = [s.d.table(), ledger(&s.d.table()), s.d.witness(), s.d.keystore(), s.d.unlock()];
    let before: Vec<_> = files.iter().map(|f| bytes(f)).collect();
    s.t.mock().set_down(true);
    let out = s.change("bao");
    let told = said(&out);
    assert_eq!(out.status.code(), Some(1), "the change ran with OpenBao down: {told}");
    assert!(told.contains("Nothing was changed"), "the refusal does not say nothing was changed: {told}");
    assert_eq!(files.iter().map(|f| bytes(f)).collect::<Vec<_>>(), before, "a change refused with OpenBao down wrote a file");
    s.t.mock().set_down(false);
    assert!(s.t.mock().keys().is_empty(), "a refused change made Transit keys");
    assert!(!s.d.p("data.keys/keystore.table.before-custodian-change").exists());
}

/// A keys directory put back from an older copy — the key table with its
/// ledger, behind the witness the data directory keeps — is refused by name,
/// with nothing written: its realms are moved to fresh keys by a boot first,
/// which the refusal says.
#[test]
fn the_custodian_change_is_refused_over_a_key_table_restored_from_an_older_copy() {
    let s = seeded("restored", Transit::stand_in());
    let (table, led) = (s.d.table(), ledger(&s.d.table()));
    let old = (bytes(&table).expect("table"), bytes(&led).expect("ledger"));
    // The table moves on.
    let mut p = Proc::start(&s.current, &s.d.data());
    let addr = p.addr();
    ok(&mut session(addr, "kate"), "ROTATE KEYS FOR REALM 7");
    ok(&mut session(addr, "alice"), "CREATE (:Kept {v: 'after the copy'})");
    p.kill();
    std::fs::write(&table, &old.0).expect("put the table back");
    std::fs::write(&led, &old.1).expect("put its ledger back");
    let files = [table.clone(), led.clone(), s.d.witness()];
    let before: Vec<_> = files.iter().map(|f| bytes(f)).collect();
    let out = s.change("bao");
    let told = said(&out);
    assert_eq!(out.status.code(), Some(1), "the change ran over a restored table: {told}");
    assert!(told.contains("put back from an older copy"), "the refusal does not say why: {told}");
    assert!(
        told.contains("given with --config") && !told.contains("given with --target-config"),
        "the refusal before the switch does not name the configuration that serves the table: {told}"
    );
    assert_eq!(files.iter().map(|f| bytes(f)).collect::<Vec<_>>(), before, "the refused change wrote a file");
    assert!(s.t.mock().keys().is_empty());
}

/// The two configurations must describe one table moving: a target naming
/// another key table, other customer-held keys or another audit trail is
/// refused as a usage error, and so is a target that does not name OpenBao,
/// or a current one that does. Nothing is asked of OpenBao.
#[test]
fn the_custodian_change_refuses_a_target_that_names_another_table_tenants_or_trail() {
    let s = seeded("targets", Transit::stand_in());
    let section = s.t.section(&s.d);
    let elsewhere = target_config_at(&s.d, "conf/elsewhere.toml", &section, "")
        .to_string_lossy()
        .to_string();
    std::fs::write(
        &elsewhere,
        std::fs::read_to_string(&elsewhere)
            .expect("read")
            .replace(&lit(&s.d.keystore()), &lit(&s.d.p("other.keys/keystore"))),
    )
    .expect("write");
    let tenants = target_config_at(
        &s.d,
        "conf/tenants.toml",
        &section,
        "[[keys.tenant]]\nname = \"acme\"\nkey = \"acme-key\"\nrealm = 8\n",
    );
    let trail = target_config_at(&s.d, "conf/trail.toml", &section, "");
    std::fs::write(
        &trail,
        std::fs::read_to_string(&trail).expect("read") + &format!("[audit]\ndir = {}\n", lit(&s.d.p("elsewhere.audit"))),
    )
    .expect("write");
    let cases = [
        (PathBuf::from(&elsewhere), "two key tables"),
        (tenants, "[[keys.tenant]] differs"),
        (trail, "audit trail apart"),
        (s.current.clone(), "must name custodian = \"bao\""),
    ];
    let asked = s.t.mock().log().len();
    for (target, why) in cases {
        let out = change_with(&s.current, &target, "bao", &s.d.data(), &[]);
        let told = said(&out);
        assert_eq!(out.status.code(), Some(2), "{why}: {told}");
        assert!(told.contains(why), "the refusal does not say {why:?}: {told}");
    }
    let out = change_with(&s.target, &s.target, "bao", &s.d.data(), &[]);
    assert_eq!(out.status.code(), Some(2), "{}", said(&out));
    assert!(said(&out).contains("names custodian = \"bao\" already"), "{}", said(&out));
    assert_eq!(s.t.mock().log().len(), asked, "a refused usage asked OpenBao: {:?}", &s.t.mock().log()[asked..]);
    assert_eq!(custodians_of(&s.d.table()), ["keystore".to_string()].into());
}

/// OpenBao holding a Transit key the rows would go under already, or a key
/// table's record at the place the target names, when the table records
/// holding nothing there, is another server's — or an earlier attempt's,
/// which its revert should have deleted: the change is refused by name, and
/// writes nothing.
#[test]
fn the_custodian_change_refuses_transit_keys_or_an_anchor_another_server_holds() {
    for (what, why) in [("key", "holds a Transit key engram-realm-7 already"), ("record", "holds a key table's generation")] {
        let s = seeded(&format!("another-{what}"), Transit::stand_in());
        let bao = s.t.mock();
        match what {
            "key" => bao.create_key("engram-realm-7"),
            _ => bao.put_kv("engram-realm-key-table", &[("generation", "40")]),
        }
        let files = [s.d.table(), ledger(&s.d.table()), s.d.witness()];
        let before: Vec<_> = files.iter().map(|f| bytes(f)).collect();
        let out = s.change("bao");
        let told = said(&out);
        assert_eq!(out.status.code(), Some(1), "{what}: the change ran over another server's {what}: {told}");
        assert!(told.contains(why), "{what}: the refusal does not say why: {told}");
        assert_eq!(files.iter().map(|f| bytes(f)).collect::<Vec<_>>(), before, "{what}: the refused change wrote a file");
        assert_eq!(custodians_of(&s.d.table()), ["keystore".to_string()].into());
        assert!(!bao.log().iter().any(|l| l.starts_with("POST transit/")), "{what}: {:?}", bao.log());
    }
}

/// The key events on the audit chain beside the seeded data directory,
/// opened under the keys its target configuration names, as the trail's
/// records' operations.
fn key_events(s: &Seeded) -> Vec<String> {
    let sec = engram_server::config::SecurityConfig::load(&s.target).expect("loads");
    let keys = sec.keys.as_ref().expect("[keys]");
    let (custodian, _) = engram_server::bao::custodians(keys).expect("the custodians");
    key_events_through(s, custodian.expect("OpenBao wraps the server's keys"))
}

/// [`key_events`], the table under the keystore the way back made.
fn key_events_under_the_keystore(s: &Seeded) -> Vec<String> {
    let ks = engram_keystore::Keystore::open(&s.d.keystore(), &engram_keystore::UnlockSource::File(s.d.unlock()), None)
        .expect("the keystore the way back made");
    key_events_through(s, Arc::new(ks.custodian(Arc::new(engram_crypto::SystemKeyRng::new()))))
}

/// The key events on the audit chain, its key opened through `custodian`.
fn key_events_through(s: &Seeded, custodian: Arc<dyn Custodian>) -> Vec<String> {
    let table = FileKeyTable::open_read_only(&s.d.table()).expect("the key table");
    let ring = Arc::new(engram_crypto::KeyRing::new(
        custodian,
        Arc::new(table),
        Arc::new(engram_crypto::SystemKeyRng::new()),
        engram_crypto::KeyRingConfig::default(),
    ));
    let cipher = engram_audit::KeyRingCipher::existing(ring).expect("the audit key is in it");
    let (_, entries, _) = engram_log::Wal::open_anchored(&s.d.p("data.audit/audit.wal")).expect("read the chain");
    entries
        .iter()
        .filter_map(|e| match engram_audit::open_entry(&cipher, e).expect("a record opens under the audit key").event {
            engram_audit::AuditEvent::Key { op, .. } => Some(op),
            _ => None,
        })
        .collect()
}

/// The change is on the audit trail the server keeps: its start, sealed under
/// the audit key as the keystore wraps it, and its end, with how many rows it
/// moved, sealed under the same key as OpenBao wraps it — one chain, read
/// after under the configuration that names OpenBao.
#[test]
fn the_custodian_change_is_on_the_audit_trail() {
    let s = seeded("trail", Transit::stand_in());
    let rows = rows_under(&s.d.table()).len();
    let out = s.change("bao");
    assert!(out.status.success(), "{}", said(&out));
    let events = key_events(&s);
    let begun = events.iter().position(|e| e == "change custodian to bao begun");
    let ended = events.iter().position(|e| *e == format!("change custodian to bao: {rows} key row(s) moved"));
    assert!(
        matches!((begun, ended), (Some(b), Some(e)) if b < e),
        "the trail does not record the change's start and then its end: {events:?}"
    );
}

// ─── The least policy, and the budget of calls ──────────────────────────────

/// The least policy a server whose keys OpenBao wraps under the prefix
/// `engram0-realm-` holds, as the book gives it (encryption.md, "Moving the
/// keys between the keystore and OpenBao"): its Transit keys made, read,
/// used and deleted with no parameter but the key type and the deletion
/// switch, its key table's record and the column generations beside it, and
/// its token's renewal.
const SERVER_POLICY: &str = r#"
path "transit/keys/engram0-realm-*" {
  capabilities = ["create", "read", "update", "delete"]
  allowed_parameters = { "type" = ["aes256-gcm96"], "deletion_allowed" = [] }
}
path "transit/encrypt/engram0-realm-*" { capabilities = ["update"] }
path "transit/decrypt/engram0-realm-*" { capabilities = ["update"] }
path "secret/data/engram0-realm-key-table" { capabilities = ["create", "read", "update"] }
path "secret/data/engram0-realm-key-table-columns" { capabilities = ["create", "read", "update"] }
path "secret/metadata/engram0-realm-key-table" { capabilities = ["read"] }
path "secret/metadata/engram0-realm-key-table-columns" { capabilities = ["read"] }
path "auth/token/renew-self" { capabilities = ["update"] }
"#;

/// The ceremony's own policy: the server's, without deletion.
const CEREMONY_POLICY: &str = r#"
path "transit/keys/engram0-realm-*" {
  capabilities = ["create", "read", "update"]
  allowed_parameters = { "type" = ["aes256-gcm96"] }
}
path "transit/encrypt/engram0-realm-*" { capabilities = ["update"] }
path "transit/decrypt/engram0-realm-*" { capabilities = ["update"] }
path "secret/data/engram0-realm-key-table" { capabilities = ["create", "read", "update"] }
path "secret/data/engram0-realm-key-table-columns" { capabilities = ["create", "read", "update"] }
path "secret/metadata/engram0-realm-key-table" { capabilities = ["read"] }
path "secret/metadata/engram0-realm-key-table-columns" { capabilities = ["read"] }
path "auth/token/renew-self" { capabilities = ["update"] }
"#;

/// The ceremony, logged in by AppRole and held to its policy, and then the
/// server, held to its own — serving, writing, rotating a realm's keys, past
/// a renewal of its token, and dropping a namespace, which deletes the
/// namespace's Transit key — ask OpenBao for nothing their policies do not
/// grant. A refused request would be a boot or a statement refused in
/// production, or a 403 on OpenBao's audit device at every renewal.
#[test]
fn the_ceremony_and_the_server_need_nothing_outside_their_policies() {
    let bao = MockBao::start(Duration::from_secs(4));
    let t = Transit::StandIn(bao.clone());
    let d = Dir::new("policies");
    bao.add_approle("engram-server", "the-secret");
    let section = format!(
        "[bao]\naddress = \"{}\"\n[bao.auth]\nmethod = \"approle\"\nrole_id = \"engram-server\"\nsecret_id = {}\n",
        bao.address(),
        d.secret("secret-id", "the-secret")
    );
    let current = current_config(&d);
    let target = target_config_at(&d, "conf/target.toml", &section, "transit_prefix = \"engram0-realm-\"\n");
    let mut p = Proc::start(&current, &d.data());
    let addr = p.addr();
    seed(addr);
    let answered = answers(addr);
    p.kill();

    bao.grant_only(mock::policy(CEREMONY_POLICY));
    let out = change_with(&current, &target, "bao", &d.data(), &[]);
    assert!(out.status.success(), "the change under its policy: {}", said(&out));
    assert_eq!(bao.refused_by_policy(), Vec::<String>::new(), "the change asked for what its policy does not grant");

    bao.grant_only(mock::policy(SERVER_POLICY));
    let mut p = Proc::start(&target, &d.data());
    let addr = p.addr();
    assert_eq!(answers(addr), answered);
    ok(&mut session(addr, "alice"), "CREATE (:Kept {v: 'under the policy'})");
    ok(&mut session(addr, "kate"), "ROTATE KEYS FOR REALM 7");
    // Past a renewal of the token, at two thirds of its four seconds.
    std::thread::sleep(Duration::from_secs(4));
    ok(&mut session(addr, "alice"), "CREATE (:Kept {v: 'after a renewal'})");
    let rows = ok(&mut session(addr, "kate"), "DROP NAMESPACE 1 FOR REALM 8");
    let Value::Str(id) = rows[0][0].clone() else {
        panic!("a request id: {rows:?}");
    };
    ok(&mut session(addr, "omar"), &format!("APPROVE REQUEST '{id}'"));
    assert!(!t.has_key("engram0-realm-8-ns-1"), "the drop did not delete the namespace's Transit key");
    assert!(
        bao.log().iter().any(|l| l == "POST auth/token/renew-self"),
        "the control: the token was renewed: {:?}",
        bao.log()
    );
    p.settle();
    assert_eq!(bao.refused_by_policy(), Vec::<String>::new(), "the server asked for what its policy does not grant");
    let rotated: Vec<String> = bao.log().into_iter().filter(|l| l.ends_with("/rotate")).collect();
    assert!(rotated.is_empty(), "the server asked OpenBao to rotate a Transit key: {rotated:?}");
    p.kill();
}

/// What the server's least policy lets its token do to a Transit key, held
/// as OpenBao holds a token to the policies it carries: one pattern applies
/// to a path, an exact path before any other, and otherwise the
/// highest-priority one that names it, a pattern whose first `+` or `*`
/// comes earlier ranking lower. So the glob over the server's keys reaches a
/// key's rotation, which takes no parameter, as the book says; a `deny` of
/// `transit/keys/+/rotate` in a policy beside it refuses nothing, its `+`
/// coming before the glob's `*`; and a `deny` by a key's exact path refuses
/// that key's rotation alone. The glob's `allowed_parameters` still refuses a
/// minimum decryption version, an export and a trim.
#[test]
fn the_servers_least_policy_reaches_a_transit_keys_rotation_as_the_book_says() {
    let bao = MockBao::start(Duration::from_secs(3600));
    for key in ["engram0-realm-7", "engram0-realm-9"] {
        bao.create_key(key);
    }
    bao.add_approle("engram-server", "the-secret");
    let login = || {
        engram_bao::BaoClient::connect(engram_bao::BaoSettings {
            address: bao.address(),
            namespace: None,
            ca_pem: None,
            auth: engram_bao::BaoAuth::AppRole {
                mount: "approle".into(),
                role_id: "engram-server".into(),
                secret_id: engram_bao::SecretId::fixed(zeroize::Zeroizing::new("the-secret".into())),
            },
            timeout: Duration::from_secs(5),
        })
        .expect("a login")
    };
    let refused = |method: &str, path: &str| bao.refused_by_policy().contains(&format!("{method} {path}"));
    let rotate = |client: &Arc<engram_bao::BaoClient>, key: &str| {
        let path = format!("transit/keys/{key}/rotate");
        let _ = client.request("POST", &path, None);
        !refused("POST", &path)
    };

    bao.grant_only(mock::policy(SERVER_POLICY));
    let client = login();
    assert!(rotate(&client, "engram0-realm-7"), "the glob over the server's keys does not reach a key's rotation");
    for (path, body) in [
        ("transit/keys/engram0-realm-7/config", serde_json::json!({ "min_decryption_version": 2 })),
        ("transit/keys/engram0-realm-7/config", serde_json::json!({ "exportable": true })),
        ("transit/keys/engram0-realm-7/trim", serde_json::json!({ "min_available_version": 2 })),
    ] {
        let _ = client.request("POST", path, Some(body.clone()));
        assert!(refused("POST", path), "{path} {body} was let through the glob's allowed_parameters");
    }

    bao.grant_only([mock::policy(SERVER_POLICY), mock::policy(r#"path "transit/keys/+/rotate" { capabilities = ["deny"] }"#)].concat());
    let client = login();
    assert!(
        rotate(&client, "engram0-realm-9"),
        "a deny of transit/keys/+/rotate refused a rotation the glob, whose wildcard comes later, grants"
    );

    bao.grant_only(
        [mock::policy(SERVER_POLICY), mock::policy(r#"path "transit/keys/engram0-realm-7/rotate" { capabilities = ["deny"] }"#)]
            .concat(),
    );
    let client = login();
    assert!(!rotate(&client, "engram0-realm-7"), "a deny by the key's exact path did not refuse its rotation");
    let before = bao.refused_by_policy().len();
    assert!(rotate(&client, "engram0-realm-9"), "a deny by one key's exact path refused another's rotation");
    assert_eq!(bao.refused_by_policy().len(), before);
}

/// What a change to OpenBao of the seeded store, with `realms` realms more,
/// asked of OpenBao and wrote, counted in this process.
#[derive(Debug)]
struct Spent {
    /// The key rows it moved, and the Transit keys they went under.
    rows: usize,
    keys: usize,
    /// Its Transit calls, and the encrypts among them.
    transit: usize,
    encrypts: usize,
    /// Its calls to the KV mount the key table's record is at, as
    /// `METHOD path`.
    kv: Vec<String>,
    /// Its whole writes of the key table, each a synced temporary published
    /// by a rename, and the changes it appended to it.
    rewrites: usize,
    appended: u64,
}

/// `realms` realms more under the keystore beside the seeded data directory,
/// from realm 1000 on — each a data generation and a stable key, as a boot
/// over the configuration with no `[keys]` makes them — written in one write
/// of the table rather than one a realm.
fn more_realms(s: &Seeded, realms: u32) {
    let ks = engram_keystore::Keystore::open(&s.d.keystore(), &engram_keystore::UnlockSource::File(s.d.unlock()), None)
        .expect("the keystore beside the data");
    let keystore = ks.custodian(Arc::new(engram_crypto::SystemKeyRng::new()));
    let rows: Vec<(engram_crypto::KeyId, KeyRow)> = (1000..1000 + realms)
        .flat_map(|r| {
            let realm = engram_key::Realm(r);
            [engram_crypto::KeyId::new(realm, engram_crypto::KeyEpoch(1)), engram_crypto::KeyId::new(realm, engram_crypto::STABLE_EPOCH)]
        })
        .map(|id| {
            let material = engram_crypto::KeyMaterial::new([(id.realm.0 % 251) as u8; 32]);
            let wrapped = keystore.wrap(id, &material).expect("wrapped by the keystore");
            (id, KeyRow::Live { wrapped, created_at_ms: 5 })
        })
        .collect();
    FileKeyTable::open(&s.d.table()).expect("the key table").put_all(rows).expect("the realms' rows");
}

fn spent_moving(tag: &str, realms: u32) -> Spent {
    let s = seeded(tag, Transit::stand_in());
    more_realms(&s, realms);
    let rows = rows_under(&s.d.table()).len();
    let bao = s.t.mock();
    bao.keep_alive(true);
    let asked = bao.log().len();
    let (code, trace) = engram_observe::with_trace(|| change_here(&s.current, &s.target, "bao", &s.d.data()));
    assert_eq!(code, 0, "{realms} realms more: the change was refused");
    let log = bao.log()[asked..].to_vec();
    let transit: Vec<&String> = log.iter().filter(|l| l.contains(" transit/")).collect();
    Spent {
        rows,
        keys: bao.keys().len(),
        transit: transit.len(),
        encrypts: transit.iter().filter(|l| l.starts_with("POST transit/encrypt/")).count(),
        kv: log.iter().filter(|l| l.contains(" secret/")).cloned().collect(),
        rewrites: trace
            .events()
            .iter()
            .filter(|e| e.tag == engram_observe::EventTag::CrashPointPassed && e.name == "keytable.between_write_and_publish")
            .count(),
        appended: trace.counters().get("keytable.changes appended").copied().unwrap_or(0),
    }
}

/// The change's calls to OpenBao are bounded by the rows it moves, and its
/// writes of the key table and its calls to the table's record are bounded
/// by nothing at all: at most four Transit calls a row — the key made, the
/// wrap, the unwrap that proves it, and the proof against the copy — one a
/// Transit key, to find it is not another server's, and a few for the
/// server's own keys; at most five whole writes of the key table (its
/// taking, the change's start on the audit trail, the table held to its
/// record in OpenBao, the switch, the change's end); and the same few calls
/// to that record. The writes and the record's calls are the same at 10,000
/// realms (the owner's scale rule) as at 50. Counted in this process,
/// against the stand-in with its connections kept alive as OpenBao keeps
/// them, so 10,000 realms are not as many loopback connections.
#[test]
fn the_custodian_change_keeps_its_call_and_write_budgets_at_ten_thousand_realms() {
    let few = spent_moving("budget-few", 50);
    let many = spent_moving("budget-many", 10_000);
    // The figures, for the report: counts, from one binary.
    eprintln!("50 realms more: {few:?}\n10,000 realms more: {many:?}");
    for (realms, c) in [(50, &few), (10_000, &many)] {
        assert!(c.rows >= 2 * realms, "the control: {realms} realms more, {} rows", c.rows);
        assert!(
            c.transit <= 4 * c.rows + c.keys + 8,
            "{realms} realms more: {} Transit calls for {} rows under {} Transit keys",
            c.transit,
            c.rows,
            c.keys
        );
        assert_eq!(c.encrypts, c.rows, "{realms} realms more: a row was wrapped other than once");
        assert!(c.rewrites <= 5, "{realms} realms more: the key table was written whole {} times", c.rewrites);
        assert!(
            c.rewrites as u64 + c.appended <= 7,
            "{realms} realms more: the key table was written {} times whole and {} times by an appended change",
            c.rewrites,
            c.appended
        );
    }
    assert_eq!(few.kv, many.kv, "the change's calls to the key table's record differ with its realms");
    assert!(many.kv.len() <= 16, "{} calls to the key table's record in OpenBao: {:?}", many.kv.len(), many.kv);
}

// ─── L-2059: the way back ───────────────────────────────────────────────────

/// A table moved to OpenBao, served there — written to — and moved back by
/// `--to keystore` to a new keystore beside the data directory, as the
/// configuration with no `[keys]` names it, serves every answer it served
/// before and every one written under OpenBao: the way back of a migration
/// once the server has written under OpenBao, which reverting a snapshot of
/// the volume would lose. The rows are the new keystore's, and the change
/// names the Transit keys and the record OpenBao still holds — deleting them
/// is the owner's.
#[test]
fn a_key_table_moved_to_openbao_and_back_to_a_new_keystore_serves_every_answer() {
    let s = seeded("there-and-back", Transit::stand_in());
    let out = s.change("bao");
    assert!(out.status.success(), "{}", said(&out));
    let mut p = Proc::start(&s.target, &s.d.data());
    let addr = p.addr();
    ok(&mut session(addr, "alice"), "CREATE (:Kept {v: 'under openbao'})");
    ok(&mut session(addr, "kate"), "ROTATE KEYS FOR REALM 8");
    ok(&mut session(addr, "bob"), "CREATE (:Kept {v: 'rotated under openbao'})");
    let written = answers(addr);
    p.kill();
    assert_ne!(written, s.answers, "the control: the store was written under OpenBao");

    let out = s.change("keystore");
    let told = said(&out);
    assert!(out.status.success(), "the way back was refused: {told}");
    assert!(s.d.keystore().is_file() && s.d.unlock().is_file(), "the way back made no keystore: {told}");
    assert_eq!(custodians_of(&s.d.table()), ["keystore".to_string()].into(), "a row was left under OpenBao");
    assert!(told.contains("OpenBao still holds the Transit keys") && told.contains("engram-realm-7"), "{told}");
    assert!(s.t.has_key("engram-realm-7"), "the way back deleted a Transit key, which is the owner's to delete");
    let (answered, said_at_boot) = s.served(&s.current);
    assert_eq!(answered, written, "the store moved back does not answer as it did under OpenBao");
    let wrong = restored_or_unserved(&said_at_boot);
    assert!(wrong.is_empty(), "the boot after the way back: {wrong:?}");
    let mut p = Proc::start(&s.current, &s.d.data());
    let addr = p.addr();
    begins_on(addr, &s.bookmark).unwrap_or_else(|e| panic!("a bookmark issued before both changes was refused: {e}"));
    p.kill();
}

/// A store seeded under the keystore and moved to OpenBao by the change: where
/// the way back starts.
fn moved_to_openbao(tag: &str) -> Seeded {
    let s = seeded(tag, Transit::stand_in());
    let out = s.change("bao");
    assert!(out.status.success(), "the control: the change to OpenBao: {}", said(&out));
    s
}

/// The way back stopped at any of its points leaves a table wholly under one
/// custodian, which the configuration that names it serves, never neither.
/// Stopped before its switch — its record in OpenBao taken, or every row
/// rewrapped and none written — the table is OpenBao's as it was, served by
/// the configuration given with `--config`; the keystore the run made is left
/// by the stop, nothing sealed under it, and the run again refuses it by name
/// until it is removed, as the refusal says, and then finishes. Stopped after
/// its switch — the change not yet recorded, or the copy kept for the proof
/// half retired — the table is the new keystore's, served by the
/// configuration given with `--target-config`, and the run again finishes.
#[test]
fn the_way_back_stopped_at_any_point_leaves_a_table_one_configuration_serves() {
    for (i, point) in [
        "admin.custodian_change_between_anchoring_and_the_switch",
        "keyring.between_custodian_change_rewrap_and_write",
        SWITCHED,
        "admin.custodian_change_between_zeroing_a_file_and_removing_it",
    ]
    .into_iter()
    .enumerate()
    {
        let s = moved_to_openbao(&format!("back-stop-{i}"));
        stop_change(&s, Stop::At(point), &s.target, &s.current, "keystore");
        let under = custodians_of(&s.d.table());
        assert_eq!(under.len(), 1, "{point}: the stop left rows under more than one custodian: {under:?}");
        if under.contains("bao") {
            let (answered, _) = s.served(&s.target);
            assert_eq!(answered, s.answers, "{point}: the configuration that names OpenBao does not serve the table");
            let out = s.change("keystore");
            let told = said(&out);
            assert_eq!(out.status.code(), Some(1), "{point}: the run again took the keystore the stopped run made: {told}");
            assert!(told.contains("there is a keystore at") && told.contains("Remove it"), "{point}: {told}");
            assert_eq!(custodians_of(&s.d.table()), ["bao".to_string()].into(), "{point}: {told}");
            std::fs::remove_file(s.d.keystore()).expect("the keystore the stopped run made, removed as the refusal says");
            std::fs::remove_file(s.d.unlock()).expect("its unlock file, removed with it");
        } else {
            let (answered, _) = s.served(&s.current);
            assert_eq!(answered, s.answers, "{point}: the configuration that names the keystore does not serve the table");
        }
        let out = s.change("keystore");
        let told = said(&out);
        assert!(out.status.success(), "{point}: the way back run again did not finish it: {told}");
        assert_eq!(custodians_of(&s.d.table()), ["keystore".to_string()].into(), "{point}: {told}");
        assert!(!copy_kept(&s).exists(), "{point}: the copy kept for the proof was left: {told}");
        let (answered, _) = s.served(&s.current);
        assert_eq!(answered, s.answers, "{point}: the finished way back does not serve every answer");
    }
}

/// The way back stopped after its switch, and the server then served under
/// the keystore's configuration and made to make keys — a rotation, and a
/// write under it — is finished by the way back run again all the same: every
/// row opened through the new keystore, not proven against the copy kept
/// before the switch, which holds none of the keys made since; the change
/// recorded with the rows the keystore holds; the copy retired.
#[test]
fn the_way_back_stopped_after_its_switch_finishes_when_run_again_after_the_server_made_keys() {
    let s = moved_to_openbao("back-made-keys");
    stop_change(&s, Stop::At(SWITCHED), &s.target, &s.current, "keystore");
    assert_eq!(custodians_of(&s.d.table()), ["keystore".to_string()].into(), "the switch was not made");
    assert!(copy_kept(&s).is_file(), "the control: the copy is left");
    let written = served_making_keys(&s, &s.current);
    let out = s.change("keystore");
    let told = said(&out);
    assert!(out.status.success(), "the way back run again after the server made keys did not finish it: {told}");
    assert!(!copy_kept(&s).exists(), "the copy kept for the proof was left: {told}");
    let rows = rows_under(&s.d.table()).len();
    assert!(told.contains(&format!("for the {rows} key row(s) the keystore holds")), "{told}");
    let finished = format!("change custodian to keystore finished: {rows} key row(s) under keystore");
    let events = key_events_under_the_keystore(&s);
    assert!(events.contains(&finished), "the way back was not recorded ({finished:?}): {events:?}");
    let (answered, _) = s.served(&s.current);
    assert_eq!(answered, written, "the finished way back does not serve what was written after the stop");
}

/// The way back refuses, by name and with nothing written — not the table,
/// its ledger, the data directory's witness, nor a keystore or an unlock
/// file, nor anything in OpenBao — a keystore already at the place the target
/// names, another table's or one an earlier run made, which it never takes;
/// and OpenBao not answering, through which every row is opened.
#[test]
fn the_way_back_refuses_a_keystore_already_at_its_place_or_openbao_down_and_writes_nothing() {
    for (case, why) in [("there", "there is a keystore at"), ("down", "Nothing was changed")] {
        let s = moved_to_openbao(&format!("back-refused-{case}"));
        let bao = s.t.mock();
        if case == "there" {
            std::fs::write(s.d.keystore(), b"another table's keystore").expect("a keystore at the target's place");
        } else {
            bao.set_down(true);
        }
        let files = [s.d.table(), ledger(&s.d.table()), s.d.witness(), s.d.keystore()];
        let before: Vec<_> = files.iter().map(|f| bytes(f)).collect();
        let asked = bao.log().len();
        let out = s.change("keystore");
        let told = said(&out);
        bao.set_down(false);
        assert_eq!(out.status.code(), Some(1), "{case}: the way back ran: {told}");
        assert!(told.contains(why), "{case}: the refusal does not say why: {told}");
        assert_eq!(files.iter().map(|f| bytes(f)).collect::<Vec<_>>(), before, "{case}: the refused way back wrote a file");
        assert!(!s.d.unlock().exists(), "{case}: the refused way back made unlock material");
        assert_eq!(custodians_of(&s.d.table()), ["bao".to_string()].into());
        let wrote: Vec<String> =
            bao.log()[asked..].iter().filter(|l| !l.starts_with("GET") && !l.contains(" auth/")).cloned().collect();
        assert!(wrote.is_empty(), "{case}: the refused way back asked OpenBao for more than reads: {wrote:?}");
    }
}

/// A key table that records holding its generation at one place in OpenBao,
/// changed with a configuration that names another place where nothing is
/// recorded, is refused by name before anything is written: a place the
/// table never wrote tells nothing of how far it had got, and holding the
/// table to it would close every fence. The way back, its `--config` naming
/// another KV mount.
#[test]
fn the_custodian_change_refuses_a_table_recorded_only_at_another_place_and_writes_nothing() {
    let s = moved_to_openbao("recorded-elsewhere");
    let bao = s.t.mock();
    bao.mount_kv("other-kv");
    let elsewhere = target_config_at(&s.d, "conf/other-kv.toml", &s.t.section(&s.d), "anchor_mount = \"other-kv\"\n");
    let files = [s.d.table(), ledger(&s.d.table()), s.d.witness()];
    let before: Vec<_> = files.iter().map(|f| bytes(f)).collect();
    let asked = bao.log().len();
    let out = change_with(&elsewhere, &s.current, "keystore", &s.d.data(), &[]);
    let told = said(&out);
    assert_eq!(out.status.code(), Some(1), "the change ran with a place the table never wrote: {told}");
    assert!(told.contains("a place the table never wrote"), "the refusal does not say why: {told}");
    assert_eq!(files.iter().map(|f| bytes(f)).collect::<Vec<_>>(), before, "the refused change wrote a file");
    assert!(!s.d.keystore().exists() && !s.d.unlock().exists(), "the refused change made a keystore: {told}");
    assert_eq!(bao.kv_at("other-kv", "engram-realm-key-table"), None, "the refused change recorded the table at the other place");
    let wrote: Vec<String> = bao.log()[asked..].iter().filter(|l| !l.starts_with("GET") && !l.contains(" auth/")).cloned().collect();
    assert!(wrote.is_empty(), "the refused change asked OpenBao for more than reads: {wrote:?}");
}

/// A keystore the way back made is retired again when the change is refused
/// after making it and before its switch — here the copy kept for the proof
/// cannot be written, a directory in its place — so nothing is left that the
/// next run would refuse as a keystore already there: the table stays
/// OpenBao's, which the configuration that names OpenBao serves, and once the
/// directory is gone the way back run again finishes.
#[test]
fn a_keystore_the_way_back_made_is_retired_when_it_is_refused_before_its_switch() {
    let s = moved_to_openbao("back-unmade");
    std::fs::create_dir_all(copy_kept(&s)).expect("a directory where the copy goes");
    let out = s.change("keystore");
    let told = said(&out);
    assert_eq!(out.status.code(), Some(1), "the way back ran without its copy: {told}");
    assert!(told.contains("for the proof") && told.contains("were retired"), "the refusal does not say what it retired: {told}");
    assert!(!s.d.keystore().exists() && !s.d.unlock().exists(), "the keystore the refused run made was left: {told}");
    assert_eq!(custodians_of(&s.d.table()), ["bao".to_string()].into(), "{told}");
    let (answered, _) = s.served(&s.target);
    assert_eq!(answered, s.answers, "the configuration that names OpenBao does not serve the table");
    std::fs::remove_dir(copy_kept(&s)).expect("the directory removed");
    let out = s.change("keystore");
    assert!(out.status.success(), "the way back run again did not finish: {}", said(&out));
    assert_eq!(custodians_of(&s.d.table()), ["keystore".to_string()].into());
}

/// An unlock file already at the place the target configuration names — the
/// operator's own, made by `keystore init` — is what the keystore the way
/// back makes opens with, and is never the way back's to retire: refused
/// after making its keystore and before its switch (the copy kept for the
/// proof cannot be written, a directory in its place), the way back retires
/// the keystore it made and leaves the unlock file byte for byte. Once the
/// directory is gone it finishes, under a keystore that file opens.
#[test]
fn the_way_back_refused_before_its_switch_keeps_an_unlock_file_that_was_there_before_it() {
    let s = moved_to_openbao("back-unlock-there");
    let init = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(["keystore", "init", "--keystore"])
        .arg(s.d.p("elsewhere.keys/keystore"))
        .arg("--unlock")
        .arg(format!("file:{}", s.d.unlock().display()))
        .stdin(Stdio::null())
        .output()
        .expect("run the binary");
    assert!(init.status.success(), "the control: keystore init made an unlock file at the target's place: {}", said(&init));
    let material = bytes(&s.d.unlock()).expect("the control: the unlock file is there");
    std::fs::create_dir_all(copy_kept(&s)).expect("a directory where the copy goes");
    let out = s.change("keystore");
    let told = said(&out);
    assert_eq!(out.status.code(), Some(1), "the way back ran without its copy: {told}");
    assert!(!s.d.keystore().exists(), "the keystore the refused run made was left: {told}");
    assert_eq!(bytes(&s.d.unlock()), Some(material.clone()), "the refused way back retired an unlock file it did not make: {told}");
    assert_eq!(custodians_of(&s.d.table()), ["bao".to_string()].into(), "{told}");

    std::fs::remove_dir(copy_kept(&s)).expect("the directory removed");
    let out = s.change("keystore");
    assert!(out.status.success(), "the way back run again did not finish: {}", said(&out));
    assert_eq!(custodians_of(&s.d.table()), ["keystore".to_string()].into());
    assert_eq!(bytes(&s.d.unlock()), Some(material), "the way back changed the unlock file that was there");
    assert!(
        key_events_under_the_keystore(&s).iter().any(|e| e.starts_with("change custodian to keystore")),
        "the way back's keystore does not open with the unlock file that was there"
    );
}

/// The configuration the way back moves the table to with its own `[keys]`:
/// the keystore beside the data directory, as the one with no `[keys]` names
/// it, unlocked by the file at `unlock`, which colocation is not allowed for.
fn unlock_file_config(d: &Dir, unlock: &Path) -> PathBuf {
    let path = d.p("conf/unlock-file.toml");
    std::fs::write(
        &path,
        format!(
            "[auth]\nadmin_step_up = false\n{}\n{}\n[keys]\nkeystore = {}\nunlock_file = {}\n",
            accounts(d),
            pki().tls_section(),
            lit(&d.keystore()),
            lit(unlock),
        ),
    )
    .expect("write the configuration");
    path
}

/// A way back whose `--split` does not fit its target's unlock setting —
/// shares asked for a keystore the target opens with an unlock file, or none
/// for one it opens with unlock_shares — is a usage error, exit 2, refused
/// before OpenBao is asked anything and the key table is taken: the table,
/// its ledger and the data directory's witness byte for byte, the table's
/// record in OpenBao at the version it was, and no keystore made, no unlock
/// file and no share.
#[test]
fn the_way_back_refuses_a_split_its_target_does_not_unlock_with_as_a_usage_error() {
    let s = moved_to_openbao("back-split-mismatch");
    let dir = s.d.p("shares");
    let dir_arg = dir.display().to_string();
    let split = ["--split", "2/3", "--share-dir", dir_arg.as_str()];
    let shares = shares_config(&s.d, &dir);
    let bao = s.t.mock();
    let files = [s.d.table(), ledger(&s.d.table()), s.d.witness()];
    let before: Vec<_> = files.iter().map(|f| bytes(f)).collect();
    let version = || bao.kv_version_at("secret", "engram-realm-key-table");
    let recorded = version();
    assert!(recorded > 0, "the control: the move to OpenBao recorded the table");
    let cases: [(&PathBuf, &[&str], &str); 2] =
        [(&s.current, &split[..], "not unlock_shares"), (&shares, &[], "give --split K/N")];
    for (target, more, why) in cases {
        let asked = bao.log().len();
        let out = change_with(&s.target, target, "keystore", &s.d.data(), more);
        let told = said(&out);
        assert_eq!(out.status.code(), Some(2), "{why}: --split and the target's unlock setting do not fit, and it is no usage error: {told}");
        assert!(told.contains(why), "the refusal does not say {why:?}: {told}");
        assert_eq!(files.iter().map(|f| bytes(f)).collect::<Vec<_>>(), before, "{why}: the refused way back wrote a file");
        assert_eq!(version(), recorded, "{why}: the refused way back wrote the table's record in OpenBao");
        assert_eq!(bao.log()[asked..].to_vec(), Vec::<String>::new(), "{why}: a usage error asked OpenBao");
        assert!(!s.d.keystore().exists() && !s.d.unlock().exists(), "{why}: the refused way back made a keystore: {told}");
        assert!(!dir.join("share-1").exists(), "{why}: the refused way back dealt a share: {told}");
        assert_eq!(custodians_of(&s.d.table()), ["bao".to_string()].into(), "{why}: {told}");
    }
}

/// A way back whose target names its new keystore's unlock file on the
/// data's filesystem, without allow_colocated_unlock, is refused by name as
/// `keystore init` refuses it and a boot would — and before the key table is
/// taken: nothing written, not the table, its ledger, the witness, the
/// table's record in OpenBao, a keystore nor the unlock file, and nothing
/// asked of OpenBao but reads.
#[test]
fn the_way_back_refuses_unlock_material_beside_the_data_before_it_takes_the_table() {
    let s = moved_to_openbao("back-beside-the-data");
    let unlock = s.d.p("secrets/new-unlock");
    let target = unlock_file_config(&s.d, &unlock);
    let bao = s.t.mock();
    let files = [s.d.table(), ledger(&s.d.table()), s.d.witness()];
    let before: Vec<_> = files.iter().map(|f| bytes(f)).collect();
    let version = || bao.kv_version_at("secret", "engram-realm-key-table");
    let recorded = version();
    let asked = bao.log().len();
    let out = change_with(&s.target, &target, "keystore", &s.d.data(), &[]);
    let told = said(&out);
    assert_eq!(out.status.code(), Some(1), "the way back made a keystore unlocked beside the data: {told}");
    assert_eq!(files.iter().map(|f| bytes(f)).collect::<Vec<_>>(), before, "the refused way back wrote a file");
    assert_eq!(version(), recorded, "the refused way back wrote the table's record in OpenBao");
    let wrote: Vec<String> = bao.log()[asked..].iter().filter(|l| !l.starts_with("GET") && !l.contains(" auth/")).cloned().collect();
    assert!(wrote.is_empty(), "the refused way back asked OpenBao for more than reads: {wrote:?}");
    assert!(
        told.contains("new-unlock") && told.contains("same filesystem as the data") && told.contains("Nothing was changed"),
        "the refusal does not name the unlock file and why: {told}"
    );
    assert!(!s.d.keystore().exists() && !unlock.exists(), "the refused way back made a keystore or its unlock file: {told}");
    assert_eq!(custodians_of(&s.d.table()), ["bao".to_string()].into(), "{told}");
}

/// The configuration the way back moves the table to when its new keystore
/// is unlocked by shares: the keystore beside the data directory, as the one
/// with no `[keys]` names it, opened by any two of the shares dealt into
/// `dir`, kept beside the data as this test keeps everything.
fn shares_config(d: &Dir, dir: &Path) -> PathBuf {
    let path = d.p("conf/shares.toml");
    std::fs::write(
        &path,
        format!(
            "[auth]\nadmin_step_up = false\n{}\n{}\n[keys]\nkeystore = {}\nunlock_shares = ['file:{}', 'file:{}']\n\
             allow_colocated_unlock = true\n",
            accounts(d),
            pki().tls_section(),
            lit(&d.keystore()),
            dir.join("share-1").display(),
            dir.join("share-2").display(),
        ),
    )
    .expect("write the configuration");
    path
}

/// The way back with `--split` deals the new keystore's shares into files of
/// their own in `--share-dir`, and never over a share already there — one an
/// earlier `keystore init` dealt, which may be the one way into a backup of
/// the keystore it was dealt for: a share directory holding share-1 is
/// refused by name before anything is written, share-1 left byte for byte,
/// and no keystore, no other share and nothing in OpenBao made. Emptied, the
/// way back finishes.
#[test]
fn the_way_back_never_deals_a_share_over_one_already_in_its_share_dir() {
    let s = moved_to_openbao("back-share-there");
    let dir = s.d.p("shares");
    std::fs::create_dir_all(&dir).expect("dir");
    let share = dir.join("share-1");
    let earlier = b"a share an earlier ceremony dealt".to_vec();
    std::fs::write(&share, &earlier).expect("a share already there");
    let shares = shares_config(&s.d, &dir);
    let dir_arg = dir.display().to_string();
    let split = ["--split", "2/3", "--share-dir", dir_arg.as_str()];
    let files = [s.d.table(), ledger(&s.d.table()), s.d.witness()];
    let before: Vec<_> = files.iter().map(|f| bytes(f)).collect();
    let bao = s.t.mock();
    let asked = bao.log().len();
    let out = change_with(&s.target, &shares, "keystore", &s.d.data(), &split);
    let told = said(&out);
    assert_eq!(out.status.code(), Some(1), "the way back dealt shares into a directory holding one: {told}");
    assert_eq!(bytes(&share), Some(earlier), "the refused way back destroyed a share it did not make: {told}");
    assert!(told.contains("share-1") && told.contains("never overwritten"), "the refusal does not name the share: {told}");
    assert!(!s.d.keystore().exists(), "the refused way back left a keystore: {told}");
    assert!(!dir.join("share-2").exists() && !dir.join("share-3").exists(), "the refused way back dealt shares: {told}");
    assert_eq!(files.iter().map(|f| bytes(f)).collect::<Vec<_>>(), before, "the refused way back wrote a file");
    assert_eq!(custodians_of(&s.d.table()), ["bao".to_string()].into(), "{told}");
    let wrote: Vec<String> = bao.log()[asked..].iter().filter(|l| !l.starts_with("GET") && !l.contains(" auth/")).cloned().collect();
    assert!(wrote.is_empty(), "the refused way back asked OpenBao for more than reads: {wrote:?}");

    std::fs::remove_file(&share).expect("the earlier share moved away");
    let out = change_with(&s.target, &shares, "keystore", &s.d.data(), &split);
    assert!(out.status.success(), "the way back into an emptied share directory: {}", said(&out));
    assert_eq!(custodians_of(&s.d.table()), ["keystore".to_string()].into());
}

/// The way back to a keystore unlocked by shares: `--split 2/3 --share-dir
/// DIR`, with a target whose `[keys]` names two of the new keystore's shares
/// in `unlock_shares`. A table moved to OpenBao and written there moves back,
/// its three shares dealt into DIR and no unlock file made, and the target
/// serves every answer it served under OpenBao, with nothing found restored
/// and no realm unserved, and takes a bookmark issued before both changes.
#[test]
fn a_key_table_moved_to_openbao_and_back_to_a_keystore_unlocked_by_shares_serves_every_answer() {
    let s = moved_to_openbao("back-split");
    let mut p = Proc::start(&s.target, &s.d.data());
    let addr = p.addr();
    ok(&mut session(addr, "alice"), "CREATE (:Kept {v: 'under openbao'})");
    ok(&mut session(addr, "kate"), "ROTATE KEYS FOR REALM 8");
    ok(&mut session(addr, "bob"), "CREATE (:Kept {v: 'rotated under openbao'})");
    let written = answers(addr);
    p.kill();
    assert_ne!(written, s.answers, "the control: the store was written under OpenBao");

    let dir = s.d.p("shares");
    let shares = shares_config(&s.d, &dir);
    let dir_arg = dir.display().to_string();
    let out = change_with(&s.target, &shares, "keystore", &s.d.data(), &["--split", "2/3", "--share-dir", dir_arg.as_str()]);
    let told = said(&out);
    assert!(out.status.success(), "the way back to a keystore unlocked by shares was refused: {told}");
    for i in 1..=3 {
        assert!(dir.join(format!("share-{i}")).is_file(), "share-{i} was not dealt: {told}");
    }
    assert!(s.d.keystore().is_file() && !s.d.unlock().exists(), "the way back to shares made no keystore, or an unlock file: {told}");
    assert_eq!(custodians_of(&s.d.table()), ["keystore".to_string()].into(), "a row was left under OpenBao: {told}");
    let (answered, said_at_boot) = s.served(&shares);
    assert_eq!(answered, written, "the store moved back to shares does not answer as it did under OpenBao");
    let wrong = restored_or_unserved(&said_at_boot);
    assert!(wrong.is_empty(), "the boot after the way back to shares: {wrong:?}");
    let mut p = Proc::start(&shares, &s.d.data());
    let addr = p.addr();
    begins_on(addr, &s.bookmark).unwrap_or_else(|e| panic!("a bookmark issued before both changes was refused: {e}"));
    p.kill();
}

/// What the way back's output says is the owner's to do, done: each Transit
/// key the rows were wrapped by deleted, and both secrets of the key table's
/// record deleted with their metadata (`bao kv metadata delete`), every
/// version with them.
fn shred_what_openbao_holds(s: &Seeded) {
    let bao = s.t.mock();
    for key in bao.keys() {
        bao.delete_key(&key);
    }
    for path in ["engram-realm-key-table", "engram-realm-key-table-columns"] {
        bao.set_kv(path, None, 0);
    }
}

/// The way back's cleanup, done as its output says, does not keep the table
/// from moving to OpenBao again. The record the table holds its generation
/// at is gone, and whether the table was put back cannot be told by it; but
/// the keystore's configuration, which serves the table, never reads the
/// record, and the configuration that names OpenBao serves none of its rows.
/// So the change holds the table to the record's place, closing every key's
/// fence as a restored table's are, writes the generation there afresh, and
/// refuses, naming the configuration given with `--config`: one start under
/// it moves the realms to fresh keys, and the change run again finishes,
/// with every answer served under OpenBao.
#[test]
fn a_table_moved_back_with_its_record_deleted_as_the_way_back_says_moves_to_openbao_again() {
    let s = moved_to_openbao("there-back-again");
    let out = s.change("keystore");
    assert!(out.status.success(), "the control: the way back: {}", said(&out));
    shred_what_openbao_holds(&s);
    assert_eq!(s.t.recorded_generation(), None, "the control: the record is deleted");
    assert!(s.t.mock().keys().is_empty(), "the control: the Transit keys are deleted");

    // The first run settles the table and moves nothing: with the record
    // gone, a table that took it as current and moved the rows at once
    // would seal on fences a copy put back may have rewound.
    let out = s.change("bao");
    let told = said(&out);
    assert_eq!(out.status.code(), Some(1), "the change moved a table whose record was removed without settling it: {told}");
    assert!(told.contains("treated as restored"), "the refusal does not say the table was settled as restored: {told}");
    assert!(
        told.contains("given with --config") && !told.contains("given with --target-config"),
        "the refusal before the switch does not name the configuration that serves the table: {told}"
    );
    assert_eq!(custodians_of(&s.d.table()), ["keystore".to_string()].into(), "the settling run moved rows: {told}");
    assert!(s.d.keystore().is_file() && s.d.unlock().is_file(), "the settling run retired the keystore: {told}");
    assert!(
        FileKeyTable::open_read_only(&s.d.table()).expect("the key table").restored(),
        "the settling run did not close the table's fences as a restored table's: {told}"
    );
    assert!(s.t.recorded_generation().is_some(), "the settling run did not record the generation afresh: {told}");
    // One start under --config moves the realms to fresh keys, and the
    // change run again finishes.
    let mut p = Proc::start(&s.current, &s.d.data());
    p.addr();
    p.settle();
    p.kill();
    let out = s.change("bao");
    assert!(
        out.status.success(),
        "the change to OpenBao after the way back, its cleanup and one start under --config: {}",
        said(&out)
    );
    assert_eq!(custodians_of(&s.d.table()), ["bao".to_string()].into());
    assert!(!s.d.keystore().exists() && !s.d.unlock().exists(), "the keystore was left");
    let (answered, _) = s.served(&s.target);
    assert_eq!(answered, s.answers, "the table moved to OpenBao again does not serve every answer");
}

/// A key table under the keystore found behind its record in OpenBao, at the
/// place it records writing it — the whole disk put back from an older copy
/// since it last wrote there, here after the way back — is no table the
/// keystore's configuration can settle, since it never reads the record, nor
/// one the configuration that names OpenBao serves, since it serves none of
/// its rows. So the change to OpenBao settles it itself: it holds the table
/// to the record before anything is sealed, closing every key's fence as a
/// restored table's are, moves nothing, and refuses naming the configuration
/// given with `--config`. One start under it moves the realms to fresh keys
/// and takes the table past the record, and the change run again finishes,
/// with every answer served under OpenBao and nothing found restored at the
/// boot after.
#[test]
fn a_keystore_table_behind_its_record_in_openbao_moves_there_after_one_start_under_config() {
    let s = moved_to_openbao("behind-its-record");
    let out = s.change("keystore");
    assert!(out.status.success(), "the control: the way back: {}", said(&out));
    let bao = s.t.mock();
    let path = "engram-realm-key-table";
    let generation = FileKeyTable::open_read_only(&s.d.table()).expect("the key table").generation();
    let mut record = bao.kv(path).expect("the control: the way back left the table's record");
    record.insert("generation".into(), (generation + 100).to_string());
    let fields: Vec<(&str, &str)> = record.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    bao.put_kv(path, &fields);

    let out = s.change("bao");
    let told = said(&out);
    assert_eq!(out.status.code(), Some(1), "the change ran over a table behind its record: {told}");
    assert!(told.contains("restored"), "the refusal does not say why: {told}");
    assert!(
        told.contains("given with --config") && !told.contains("given with --target-config"),
        "the refusal before the switch does not name the configuration that serves the table: {told}"
    );
    assert_eq!(custodians_of(&s.d.table()), ["keystore".to_string()].into(), "{told}");
    let (answered, _) = s.served(&s.current);
    assert_eq!(answered, s.answers, "the configuration given with --config does not serve the table it settles");

    let out = s.change("bao");
    assert!(out.status.success(), "the change to OpenBao after one start under --config: {}", said(&out));
    assert_eq!(custodians_of(&s.d.table()), ["bao".to_string()].into());
    assert!(!s.d.keystore().exists() && !s.d.unlock().exists(), "the keystore was left");
    let (answered, told) = s.served(&s.target);
    assert_eq!(answered, s.answers, "the table moved to OpenBao again does not serve every answer");
    // A column key's streams stay closed after the settle, as after any
    // restore, until ROTATE COLUMN KEY gives it a new generation: the boot
    // may say so. It finds nothing restored now, and no realm unserved.
    let wrong: Vec<&String> = restored_or_unserved(&told).into_iter().filter(|l| !l.contains("] column key ")).collect();
    assert!(wrong.is_empty(), "the boot after the change: {wrong:?}");
}

/// The way back over a key table whose record in OpenBao was removed is
/// refused by name before anything is written, and the refusal names the
/// configuration given with `--config` — the one that names OpenBao, and
/// serves the table — as the one to start: a start under it holds the table
/// to the record's place, treats it as restored and writes the generation
/// afresh, and the way back run again finishes.
#[test]
fn the_way_back_over_a_removed_record_names_the_configuration_given_with_config() {
    let s = moved_to_openbao("back-removed");
    for path in ["engram-realm-key-table", "engram-realm-key-table-columns"] {
        s.t.mock().set_kv(path, None, 0);
    }
    let files = [s.d.table(), ledger(&s.d.table()), s.d.witness()];
    let before: Vec<_> = files.iter().map(|f| bytes(f)).collect();
    let out = s.change("keystore");
    let told = said(&out);
    assert_eq!(out.status.code(), Some(1), "the way back ran over a removed record: {told}");
    assert!(told.contains("nothing is there"), "the refusal does not say why: {told}");
    assert!(
        told.contains("given with --config") && !told.contains("given with --target-config"),
        "the refusal before the switch does not name the configuration that serves the table: {told}"
    );
    assert_eq!(files.iter().map(|f| bytes(f)).collect::<Vec<_>>(), before, "the refused way back wrote a file");
    assert!(!s.d.keystore().exists() && !s.d.unlock().exists(), "the refused way back made a keystore: {told}");
    let mut p = Proc::start(&s.target, &s.d.data());
    p.addr();
    p.settle();
    p.kill();
    let out = s.change("keystore");
    assert!(out.status.success(), "the way back after a start under the configuration it named: {}", said(&out));
    assert_eq!(custodians_of(&s.d.table()), ["keystore".to_string()].into());
}
