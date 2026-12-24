#![allow(clippy::disallowed_methods)]
//! A shred is a shred under either custodian (remediation plan V8): one test
//! body, over the built-in keystore and over OpenBao's Transit (the
//! in-process stand-in engram-bao's own tests use), against the shipped
//! binary, over a real socket and across a restart. The same body runs over a
//! REAL OpenBao's Transit when `ENGRAM_TEST_BAO_ADDR` names one, with the
//! variables `engram-bao/tests/live_openbao.rs` reads, and otherwise says
//! SKIP: the server's Transit keys are under a prefix of the run's own on the
//! live mount, the token reaches the server by its variable, and every key the
//! run makes is deleted when it ends, however it ends
//! (`engram-bao/tests/support/live_bao.rs`).
//!
//! Realms 7 and 8 each write high-entropy markers. Two key administrators
//! shred realm 7 under dual control, and the server stops and starts again
//! on the same data, keys and audit directories. Then:
//!
//! * realm 7 opens nothing. Its user cannot log on, and what is asked of it
//!   is refused by name. The key table on disk, read without its lock so
//!   nothing the test does finishes a shred a server left undone, records
//!   the shred complete and holds every key the realm had as a tombstone,
//!   and no file under the keys, data or audit directory holds a byte of
//!   what wrapped them. The key ring opens none of them, and under OpenBao
//!   the realm's own Transit key and its namespace's are gone, before the
//!   restart and after it.
//!   No file under the data, keys or audit directory holds a byte of its
//!   markers, where a control arm with encryption at rest off finds them,
//!   and a file planted with one is found too: otherwise the scan would
//!   prove nothing. The scans fail on a file they cannot read.
//! * realm 8 answers its battery exactly as it did before the shred, still
//!   writes, its keys are live in the table, and the key ring unwraps each
//!   of them through its custodian.
//! * the audit chain verifies, its beacon finds it whole, and the export
//!   holds the request, its approval and the shred.

#[path = "../../engram-bao/tests/support/live_bao.rs"]
mod live_bao;
#[path = "../../engram-bao/tests/support/mock.rs"]
mod mock;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_crypto::{KeyEpoch, KeyError, KeyId, KeyRow, KeyTable, STABLE_EPOCH, is_column_epoch};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_keystore::FileKeyTable;
use engram_server::config::SecurityConfig;
use engram_test_tls::{Stream, pki};
use live_bao::{Leftovers, LiveBao};
use mock::MockBao;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// What the tenant keys are wrapped under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Custodian {
    /// The built-in keystore, unlocked from a file.
    Keystore,
    /// OpenBao's Transit, each realm under a key of its own: the stand-in.
    MockBao,
    /// The same, on a live OpenBao.
    LiveBao,
}

/// The Transit keys this test's server makes under `prefix` when OpenBao
/// wraps its own keys: realm 7's and 8's and their namespace 1's, and its own
/// realms' whatever its tenants write — the system realm's and its catalogue
/// namespace's, the bookmark key's, and the audit trail's. The live arm's
/// guard deletes each by name, so a token that may not list the mount leaves
/// none of them.
fn server_transit_keys(prefix: &str) -> Vec<String> {
    let system = engram_authz::SYSTEM_REALM.0;
    live_bao::per_realm(
        prefix,
        &[7, 8, system, engram_server::auth::BOOKMARK_KEY_REALM.0, engram_audit::AUDIT_KEY_REALM.0],
        &[(7, 1), (8, 1), (system, engram_authz::AUTHZ_NS.0)],
    )
}

/// The OpenBao whose Transit wraps the tenant keys: the stand-in, or a live
/// one, where the server's Transit keys are under the run's own prefix and
/// are deleted when the run ends, however it ends.
enum Transit {
    StandIn(MockBao),
    Live {
        bao: Box<LiveBao>,
        prefix: String,
        _leftovers: Leftovers,
    },
}

impl Transit {
    fn live(bao: LiveBao) -> Transit {
        let prefix = format!("engram-live-{}-shred-", std::process::id());
        // The server records its key table's generation beside its Transit
        // keys (remediation plan L-1225).
        let _leftovers = bao
            .leftovers(&prefix, &server_transit_keys(&prefix))
            .and_secrets(&[engram_server::at_rest::key_table_anchor_path(&bao.kv, &prefix)]);
        Transit::Live {
            bao: Box::new(bao),
            prefix,
            _leftovers,
        }
    }

    /// The Transit key that wraps `realm`'s own keys, or its namespace `ns`'s
    /// own key.
    fn key(&self, realm: u32, ns: Option<u32>) -> String {
        let prefix = match self {
            Transit::StandIn(_) => "engram-realm-",
            Transit::Live { prefix, .. } => prefix,
        };
        match ns {
            None => format!("{prefix}{realm}"),
            Some(ns) => format!("{prefix}{realm}-ns-{ns}"),
        }
    }

    /// Whether that Transit key is there.
    fn has(&self, realm: u32, ns: Option<u32>) -> bool {
        let key = self.key(realm, ns);
        match self {
            Transit::StandIn(bao) => bao.has_key(&key),
            Transit::Live { bao, .. } => bao.has_key(&key, "a shred's Transit keys"),
        }
    }
}

/// A test's directories: `conf` (the configuration and its secrets), and the
/// three a shred must leave no plaintext in — `data`, `keys` and `audit`.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let root = std::env::temp_dir().join(format!(
            "engram-shred-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "data", "keys", "audit"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Scratch(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    /// A secret in `conf`, as a reference the configuration reads.
    fn secret(&self, name: &str, value: &str) -> String {
        let p = self.p(&format!("conf/{name}"));
        std::fs::write(&p, value).expect("write");
        format!("'file:{}'", p.display())
    }
    /// The directories a shred must leave none of the realm's plaintext in.
    fn scanned(&self) -> Vec<PathBuf> {
        ["data", "keys", "audit"].iter().map(|d| self.p(d)).collect()
    }
    fn export(&self) -> String {
        std::fs::read_to_string(self.p("audit/export.jsonl")).unwrap_or_default()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// The configuration: key administrators kate and omar, realm 7's
/// administrator tad, alice in realm 7 and bob in realm 8 (each reading and
/// writing their realm), with the keys as `custodian` holds them, encryption
/// at rest `at_rest`, and the audit trail and its export under `audit`.
/// The server serves TLS, as a deployment does, and the key administrators
/// work over it with `admin_step_up` off.
fn config(d: &Scratch, custodian: Custodian, transit: Option<&Transit>, at_rest: bool) -> PathBuf {
    let phc = || engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    let mut text = format!(
        "{}\n[auth]\nadmin_step_up = false\n\
         [[auth.role]]\nname = \"r7\"\nrealm = 7\n[[auth.role]]\nname = \"r8\"\nrealm = 8\n\
         [[auth.grant]]\nrole = \"r7\"\naction = \"read\"\nresource = \"realm:7\"\n\
         [[auth.grant]]\nrole = \"r7\"\naction = \"write\"\nresource = \"realm:7\"\n\
         [[auth.grant]]\nrole = \"r8\"\naction = \"read\"\nresource = \"realm:8\"\n\
         [[auth.grant]]\nrole = \"r8\"\naction = \"write\"\nresource = \"realm:8\"\n",
        pki().tls_section()
    );
    for (who, realms, roles) in [
        ("kate", "[]", "[\"key_admin\"]"),
        ("omar", "[]", "[\"key_admin\"]"),
        ("tad", "[7]", "[\"tenant_admin:7\"]"),
        ("alice", "[7]", "[\"r7\"]"),
        ("bob", "[8]", "[\"r8\"]"),
    ] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = {realms}\nroles = {roles}\n",
            d.secret(&format!("{who}.phc"), &phc())
        ));
    }
    match (custodian, transit) {
        // A test's directories share one filesystem, which a server
        // refuses for its keystore's unlock file unless told.
        (Custodian::Keystore, _) => text.push_str(&format!(
            "[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n",
            lit(&d.p("keys/keystore")),
            lit(&d.p("keys/unlock")),
        )),
        (Custodian::MockBao, Some(Transit::StandIn(bao))) => text.push_str(&format!(
            "[bao]\naddress = \"{}\"\nverify_every_secs = 1\n[bao.auth]\nmethod = \"token\"\ntoken = {}\n\
             [keys]\nkeystore = {}\ncustodian = \"bao\"\n",
            bao.address(),
            d.secret("bao-token", "root"),
            lit(&d.p("keys/keystore")),
        )),
        // The token is named by its variable, which the server reads: the
        // live credential is in the process environment and in no file.
        (Custodian::LiveBao, Some(Transit::Live { bao, prefix, .. })) => text.push_str(&format!(
            "{}[keys]\nkeystore = {}\ncustodian = \"bao\"\ntransit_mount = \"{}\"\ntransit_prefix = \"{prefix}\"\n{}",
            bao.section_with("verify_every_secs = 1\n"),
            lit(&d.p("keys/keystore")),
            bao.mount,
            bao.anchor_line(),
        )),
        (Custodian::MockBao | Custodian::LiveBao, _) => panic!("an OpenBao custodian needs its OpenBao"),
    }
    text.push_str(&format!(
        "[encryption]\nat_rest = {at_rest}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [[namespace]]\nrealm = 7\nnamespace = 1\n[[namespace]]\nrealm = 8\nnamespace = 1\n",
        lit(&d.p("audit/trail")),
        lit(&d.p("audit/beacons")),
        lit(&d.p("audit/export.jsonl")),
    ));
    let path = d.p("conf/engram.toml");
    std::fs::write(&path, text).expect("config");
    path
}

// ─── The shipped binary ─────────────────────────────────────────────────────

/// A running server, and what it said on stderr.
struct Server {
    child: std::process::Child,
    lines: std::sync::mpsc::Receiver<String>,
    said: Vec<String>,
    addr: SocketAddr,
}

impl Server {
    /// Start the binary over `data` with `config`, and return once it
    /// answers a handshake. It says it listens once its boot is done, and a
    /// boot refused after the bind exits without saying it: that exit is
    /// told apart, and what it said is shown.
    fn start(config: &Path, data: &Path) -> Server {
        // The operator's step after a kill: the dead server's data lock.
        let _ = std::fs::remove_file(data.join(engram_store::dirlock::LOCK_FILE));
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .arg("127.0.0.1:0")
            .arg("--data-dir")
            .arg(data)
            .arg("--config")
            .arg(config)
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn the server");
        let (tx, lines) = std::sync::mpsc::channel();
        let err = child.stderr.take().expect("stderr");
        std::thread::spawn(move || {
            for l in BufReader::new(err).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        let mut said = Vec::new();
        let mut addr: Option<SocketAddr> = None;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            match lines.recv_timeout(Duration::from_millis(100)) {
                Ok(l) => {
                    if l.contains("listening on") {
                        addr = Some(l.rsplit("://").next().expect("an address").trim().parse().expect("an address"));
                    }
                    said.push(l);
                    continue;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    let _ = child.wait();
                    panic!("the server exited:\n{}", said.join("\n"));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
            if let Some(a) = addr {
                let answered = engram_test_tls::stream(a).ok().and_then(|mut sock| {
                    sock.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
                    sock.write_all(&DRIVER_HANDSHAKE).ok()?;
                    let mut v = [0u8; 4];
                    sock.read_exact(&mut v).ok()
                });
                if answered.is_some() {
                    return Server { child, lines, said, addr: a };
                }
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!("the server neither served nor exited:\n{}", said.join("\n"));
            }
        }
    }
    /// The address it serves on.
    fn addr(&mut self) -> SocketAddr {
        while let Ok(l) = self.lines.try_recv() {
            self.said.push(l);
        }
        self.addr
    }
    /// Stop it where it stands: what it answered before is durable, or the
    /// restart says otherwise.
    fn kill(self) {
        drop(self);
        std::thread::sleep(Duration::from_millis(200));
    }
}

impl Drop for Server {
    /// A failing test never leaves a server running: one that did would hold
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

/// The next message: its tag and fields.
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

/// LOGON as `who`: the reply's tag and fields, and the connection.
fn logon(addr: SocketAddr, who: &str) -> (u8, Vec<Value>, Stream) {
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
    let (tag, f, sock) = logon(addr, who);
    assert_eq!(tag, 0x70, "{who} logs on: {f:?}");
    sock
}

/// RUN + PULL: the records, or the refusal's code and message, the session
/// reset after a refusal.
fn run(sock: &mut Stream, q: &str) -> Result<Vec<Vec<Value>>, (String, String)> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_one(sock);
    if tag != 0x70 {
        let told = (field_of(&f, "code"), field_of(&f, "message"));
        assert_eq!(read_one(sock).0, 0x7E, "PULL after a failure is IGNORED");
        sock.write_all(&msg(0x0F, vec![])).expect("reset");
        assert_eq!(read_one(sock).0, 0x70, "RESET");
        return Err(told);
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
        Err(told) => told,
    }
}

fn wait_for_export(d: &Scratch, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let text = d.export();
        if text.contains(needle) {
            return text;
        }
        assert!(Instant::now() < deadline, "no {needle} in the audit export:\n{text}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

// ─── Markers, the battery, the scan ─────────────────────────────────────────

/// How many markers each realm writes.
const MARKERS: u32 = 40;

/// Realm `realm`'s `i`th marker in `arm`: 32 characters no file holds by
/// chance.
fn marker(arm: &str, realm: u32, i: u32) -> String {
    let h = blake3::hash(format!("{arm}/{realm}/{i}/{}", std::process::id()).as_bytes()).to_hex();
    format!("MKR{}", &h[..29])
}

fn markers(arm: &str, realm: u32) -> Vec<String> {
    (0..MARKERS).map(|i| marker(arm, realm, i)).collect()
}

/// `who` writes each of `markers` as a node of its realm, and reads them back.
fn write_markers(addr: SocketAddr, who: &str, markers: &[String]) {
    let mut c = session(addr, who);
    for (i, m) in markers.iter().enumerate() {
        ok(&mut c, &format!("CREATE (:Secret {{i: {i}, v: '{m}'}})"));
    }
    assert_eq!(
        ok(&mut c, "MATCH (n:Secret) RETURN count(n)"),
        vec![vec![Value::Int(i64::from(MARKERS))]],
        "{who} reads back what it wrote"
    );
}

/// What `who` is answered to a battery over its realm's markers: every
/// marker in order, an aggregate, a lookup by value and a filtered subset.
fn battery(addr: SocketAddr, who: &str, markers: &[String]) -> Vec<Vec<Vec<Value>>> {
    let mut c = session(addr, who);
    [
        "MATCH (n:Secret) RETURN n.i, n.v ORDER BY n.i".to_string(),
        "MATCH (n:Secret) RETURN count(n), min(n.i), max(n.i)".to_string(),
        format!("MATCH (n:Secret {{v: '{}'}}) RETURN n.i", markers[MARKERS as usize / 2]),
        "MATCH (n:Secret) WHERE n.i % 3 = 0 RETURN n.v ORDER BY n.v".to_string(),
    ]
    .iter()
    .map(|q| ok(&mut c, q))
    .collect()
}

/// Every file under `dir`. An entry the walk cannot read fails the test: one
/// skipped would be a file the scan never looked in.
fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("the scan cannot list {}: {e}", dir.display()));
    for e in entries {
        let p = e.unwrap_or_else(|e| panic!("the scan cannot read an entry of {}: {e}", dir.display())).path();
        if p.is_dir() {
            files(&p, out);
        } else {
            out.push(p);
        }
    }
}

/// Every file under `dirs` holding any of `needles`. A file the scan cannot
/// read fails the test rather than passing for clean: a lingering handle, a
/// lock or a permission must not hide what it holds.
fn holding(dirs: &[PathBuf], needles: &[&[u8]]) -> Vec<PathBuf> {
    let mut all = Vec::new();
    for d in dirs {
        files(d, &mut all);
    }
    let mut hits: Vec<PathBuf> = all
        .into_iter()
        .filter(|p| {
            let bytes = std::fs::read(p).unwrap_or_else(|e| panic!("the scan cannot read {}: {e}", p.display()));
            needles.iter().any(|n| bytes.windows(n.len()).any(|w| w == *n))
        })
        .collect();
    hits.sort();
    hits
}

/// What the scan looks for of `markers`: each one's first 16 bytes, so a
/// marker split by nothing but its own tail is still found.
fn prefixes(markers: &[String]) -> Vec<&[u8]> {
    markers.iter().map(|m| &m.as_bytes()[..16]).collect()
}

/// The key table as it stands on disk, read and nothing else: no lock is
/// taken and nothing is finished or written, so what a server left undone
/// is seen as it left it — beside the running server, or after it.
fn key_table(d: &Scratch) -> FileKeyTable {
    FileKeyTable::open_read_only(&d.p("keys/keystore.table")).expect("the key table reads")
}

/// Every key `realm` has in `table`, with its row.
fn key_rows(table: &FileKeyTable, realm: Realm) -> Vec<(KeyId, Option<KeyRow>)> {
    table
        .keys(realm)
        .expect("the realm's keys")
        .into_iter()
        .map(|id| (id, table.get(id).expect("a key's row")))
        .collect()
}

/// What `realm`'s live keys are wrapped as on disk: what a shred must leave
/// in no file, since whoever holds the wrapping and the custodian holds the
/// key.
fn wrappings(d: &Scratch, realm: Realm) -> Vec<Vec<u8>> {
    key_rows(&key_table(d), realm)
        .into_iter()
        .filter_map(|(_, row)| match row {
            Some(KeyRow::Live { wrapped, .. }) => Some(wrapped.bytes),
            _ => None,
        })
        .collect()
}

/// The shred is done on disk, `when`: realm 7's record is complete, every
/// key it had is a tombstone, and realm 8's keys are live. The built-in
/// keystore holds no copy of a key, so under it the tombstone is the only
/// thing a shred erases.
fn the_shred_is_done_on_disk(d: &Scratch, when: &str) {
    let table = key_table(d);
    let shreds = table.shreds().expect("the shreds");
    assert!(
        shreds.get(&Realm(7)).is_some_and(|r| r.complete),
        "{when}: realm 7's shred is not recorded complete: {shreds:?}"
    );
    let sevens = key_rows(&table, Realm(7));
    assert!(!sevens.is_empty(), "{when}: the key table holds no key realm 7 had");
    for (id, row) in &sevens {
        assert!(
            matches!(row, Some(KeyRow::Destroyed { .. })),
            "{when}: realm 7's key {id} is not a tombstone: {row:?}"
        );
    }
    let eights = key_rows(&table, Realm(8));
    assert!(!eights.is_empty(), "{when}: the key table holds no key of realm 8");
    for (id, row) in &eights {
        assert!(matches!(row, Some(KeyRow::Live { .. })), "{when}: realm 8's key {id} is not live: {row:?}");
    }
}

// ─── The arms ───────────────────────────────────────────────────────────────

/// The control: realm 7's markers written with encryption at rest off, and a
/// restart. The scan must find them, in the data directory, or its finding
/// nothing under a shred proves nothing.
fn the_control_finds_the_markers() {
    let d = Scratch::new("control");
    let config = config(&d, Custodian::Keystore, None, false);
    let sevens = markers("control", 7);
    let mut srv = Server::start(&config, &d.p("data"));
    let addr = srv.addr();
    write_markers(addr, "alice", &sevens);
    srv.kill();
    let mut srv = Server::start(&config, &d.p("data"));
    let addr = srv.addr();
    let mut alice = session(addr, "alice");
    assert_eq!(
        ok(&mut alice, "MATCH (n:Secret) RETURN count(n)"),
        vec![vec![Value::Int(i64::from(MARKERS))]],
        "the control's markers were kept across its restart"
    );
    srv.kill();
    let found = holding(&d.scanned(), &prefixes(&sevens));
    assert!(
        found.iter().any(|p| p.starts_with(d.p("data"))),
        "the control's markers were not found in its data directory, so the scan proves nothing: {found:?}"
    );
}

/// The one body: realms 7 and 8 write, realm 7 is shredded under dual
/// control, the server restarts, and every assertion of the module
/// documentation follows, with the keys as `custodian` holds them.
fn a_shred_across_a_restart(custodian: Custodian) {
    let transit = match custodian {
        Custodian::Keystore => None,
        Custodian::MockBao => Some(Transit::StandIn(MockBao::start(Duration::from_secs(3600)))),
        Custodian::LiveBao => match live_bao::from_env() {
            Some(bao) => Some(Transit::live(bao)),
            None => return,
        },
    };
    let arm = format!("{custodian:?}");
    let d = Scratch::new(&arm);
    let config = config(&d, custodian, transit.as_ref(), true);
    let (sevens, eights) = (markers(&arm, 7), markers(&arm, 8));

    let mut srv = Server::start(&config, &d.p("data"));
    let addr = srv.addr();
    write_markers(addr, "alice", &sevens);
    write_markers(addr, "bob", &eights);
    let before = battery(addr, "bob", &eights);
    assert_eq!(before[0].len(), MARKERS as usize, "the premise: realm 8's battery reads its markers");
    if let Some(t) = &transit {
        assert!(t.has(7, None), "the premise: realm 7's key is wrapped by its own Transit key");
        assert!(t.has(7, Some(1)), "the premise: realm 7's namespace's own key is wrapped by its own Transit key");
    }
    // What realm 7's keys are wrapped as, read beside the running server:
    // after the shred no file may hold it. The table's own bytes hold it
    // now, or the scan's finding nothing later would prove nothing.
    let wrapped = wrappings(&d, Realm(7));
    assert!(!wrapped.is_empty(), "the premise: realm 7's keys are wrapped in the key table");
    let wrapped: Vec<&[u8]> = wrapped.iter().map(Vec::as_slice).collect();
    let table = std::fs::read(d.p("keys/keystore.table")).expect("the key table's bytes");
    assert!(
        wrapped.iter().all(|w| table.windows(w.len()).any(|b| b == *w)),
        "the premise: the key table's file holds realm 7's wrapped keys as they are"
    );

    // The shred, under dual control: one key administrator's word is a
    // request, and a second one's approval runs it.
    let mut kate = session(addr, "kate");
    let rows = ok(&mut kate, "DESTROY KEYS FOR REALM 7");
    assert_eq!(rows[0][1], s("pending"), "one key administrator's word is a request: {rows:?}");
    let Value::Str(id) = rows[0][0].clone() else {
        panic!("a request id: {rows:?}");
    };
    let mut omar = session(addr, "omar");
    let done = ok(&mut omar, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(done[0][1], s("executed"), "{done:?}");
    // Executed means done, on disk, before any restart could finish it.
    the_shred_is_done_on_disk(&d, "once its approval says it was executed");
    let transit_keys = |when: &str| {
        if let Some(t) = &transit {
            assert!(!t.has(7, None), "{when}: realm 7's own Transit key is not gone");
            assert!(!t.has(7, Some(1)), "{when}: realm 7's namespace's Transit key is not gone");
            assert!(t.has(8, None), "{when}: realm 8's Transit key is gone");
        }
    };
    transit_keys("after the shred");
    srv.kill();

    // The restart, on the same data, keys and audit directories.
    let mut srv = Server::start(&config, &d.p("data"));
    let addr = srv.addr();

    // Realm 7 opens nothing: its user cannot log on, and what is asked of it
    // is refused by name. Her password is right: the graph is what is
    // refused her, and the refusal names the shred, which her proven
    // credential and her membership of the realm make hers to know.
    let (tag, f, _) = logon(addr, "alice");
    assert_eq!(tag, 0x7F, "the shredded realm's user logged on: {f:?}");
    assert_eq!(field_of(&f, "code"), "Neo.ClientError.Security.Unauthorized", "{f:?}");
    assert!(
        field_of(&f, "message").contains("realm 7 was shredded"),
        "the shredded realm's user was not told the realm was shredded: {f:?}"
    );
    let mut kate = session(addr, "kate");
    let (c, m) = refused(&mut kate, "DESTROY KEYS FOR REALM 7");
    assert_eq!(c, "Neo.ClientError.Statement.SemanticError", "{m}");
    assert!(m.contains("realm 7 was shredded"), "the refusal does not name the shred: {m}");
    let mut tad = session(addr, "tad");
    let (c, m) = refused(&mut tad, "GRANT READ ON GRAPH 7/1 TO r7");
    assert_eq!(c, "Neo.ClientError.Statement.SemanticError", "{m}");
    assert!(m.contains("realm 7 was shredded"), "the refusal does not name the shred: {m}");

    // Realm 8 is untouched: exactly its answers from before the shred, and
    // it still writes.
    assert_eq!(battery(addr, "bob", &eights), before, "realm 8's battery changed across the shred and restart");
    let mut bob = session(addr, "bob");
    ok(&mut bob, "CREATE (:Other {v: 'after the shred'})");
    assert_eq!(ok(&mut bob, "MATCH (n:Other) RETURN n.v"), vec![vec![s("after the shred")]]);
    // A Transit key missing at a wrap is made again: the restart, which
    // declares realm 7's namespace still, must not have wrapped anything for
    // it.
    transit_keys("after the restart");

    // On the record: the request, its approval, and the shred naming realm 7.
    let text = wait_for_export(&d, "\"op\":\"destroy\"");
    assert!(text.contains("\"op\":\"request DESTROY KEYS\""), "the request is on the record:\n{text}");
    assert!(text.contains("\"op\":\"approve DESTROY KEYS\""), "and so is its approval:\n{text}");
    assert!(
        text.lines().any(|l| l.contains("\"op\":\"destroy\"") && l.contains("\"key_realm\":7")),
        "and the shred, naming the realm:\n{text}"
    );
    srv.kill();
    transit_keys("after the last stop");

    // The chain the two runs wrote verifies with no key at all, and its
    // beacon finds it whole: an intact chain is any prefix of one, so only
    // the beacon tells a trail the restart cut short.
    let (v, b) = engram_audit::verify_file(
        &d.p("audit/trail/audit.wal"),
        &engram_audit::FileBeacons::new(d.p("audit/beacons")),
    )
    .expect("verify");
    assert!(matches!(v, engram_log::ChainVerify::Intact { .. }), "{v:?}");
    assert_eq!(b, engram_audit::BeaconCheck::Consistent, "{b:?}");

    // The shred is still done on disk, read before anything here opens the
    // table to serve from it: the restart neither undid it nor left it to
    // this test to finish. And no file holds what wrapped realm 7's keys.
    the_shred_is_done_on_disk(&d, "after the restart");
    let found = holding(&d.scanned(), &wrapped);
    assert!(found.is_empty(), "realm 7's wrapped keys are on disk after its shred: {found:?}");

    // The key ring, opened as the server opens it, now that the table has
    // been read as the server left it. Every key realm 7 had is destroyed
    // and opens nothing, nor does what its namespace was sealed under at
    // each of its generations. Every key realm 8 has unwraps through its
    // custodian — Transit, under OpenBao — and so does what its namespace is
    // sealed under.
    let seven_keys: Vec<KeyId> = key_rows(&key_table(&d), Realm(7)).into_iter().map(|(id, _)| id).collect();
    let eight_keys: Vec<KeyId> = key_rows(&key_table(&d), Realm(8)).into_iter().map(|(id, _)| id).collect();
    let generations = |ids: &[KeyId]| -> Vec<KeyEpoch> {
        ids.iter()
            .filter(|id| id.ns.is_none() && id.epoch != STABLE_EPOCH && !is_column_epoch(id.epoch))
            .map(|id| id.epoch)
            .collect()
    };
    let sec = SecurityConfig::parse(&std::fs::read_to_string(&config).expect("config")).expect("parses");
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the key ring");
    assert!(ring.is_shredded(Realm(7)).expect("asks"), "the key ring does not report realm 7 shredded");
    assert!(!generations(&seven_keys).is_empty(), "the premise: realm 7 had a data generation");
    for &id in &seven_keys {
        assert!(ring.is_destroyed(id).expect("asks"), "the key ring does not hold realm 7's key {id} destroyed");
    }
    let derived = generations(&seven_keys).into_iter().map(|e| KeyId::in_namespace(Realm(7), Namespace(1), e));
    for id in seven_keys.iter().copied().chain(derived) {
        assert!(
            matches!(ring.key(id), Err(KeyError::Destroyed(_))),
            "realm 7's key {id} is not refused as destroyed: {:?}",
            ring.key(id).map(|_| ())
        );
    }
    assert!(!ring.is_shredded(Realm(8)).expect("asks"), "the key ring reports realm 8 shredded");
    let current = ring.current_epoch(Realm(8)).expect("realm 8 has a live generation");
    assert!(generations(&eight_keys).contains(&current), "realm 8's live generation {current:?} is not in its key table");
    for id in eight_keys.iter().copied().chain([KeyId::in_namespace(Realm(8), Namespace(1), current)]) {
        assert!(ring.key(id).is_ok(), "realm 8's key {id} does not open: {:?}", ring.key(id).map(|_| ()));
    }
    drop(ring);

    // No plaintext of realm 7 on disk. A file planted with one of its markers
    // in each scanned directory is found, so the scan reads every one of
    // them; nothing else is.
    let planted: Vec<PathBuf> = d
        .scanned()
        .iter()
        .map(|dir| {
            let p = dir.join("planted-control");
            std::fs::write(&p, format!("planted: {}\n", sevens[0])).expect("plant");
            p
        })
        .collect();
    let mut planted_sorted = planted.clone();
    planted_sorted.sort();
    let found = holding(&d.scanned(), &prefixes(&sevens));
    assert_eq!(found, planted_sorted, "realm 7's plaintext is on disk after its shred");
}

#[test]
fn a_shred_is_a_shred_under_either_custodian_over_the_wire() {
    the_control_finds_the_markers();
    for custodian in [Custodian::Keystore, Custodian::MockBao] {
        a_shred_across_a_restart(custodian);
    }
}

/// The same body over a live OpenBao's Transit. The control, that the scan
/// finds markers written in the clear, is the test above's: the scan is the
/// same whoever holds the keys.
#[test]
fn a_shred_is_a_shred_under_a_live_openbao_over_the_wire() {
    a_shred_across_a_restart(Custodian::LiveBao);
}
