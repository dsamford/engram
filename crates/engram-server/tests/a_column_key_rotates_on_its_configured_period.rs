#![allow(clippy::disallowed_methods)]
//! Column keys and the bookmark key rotate on periods of their own (security
//! milestone §6.1). `[keys] column_rotation_days` gives a column key whose
//! newest generation is older than its period a new generation, as
//! `ROTATE COLUMN KEY` does, and puts it on the audit record; `[keys]
//! bookmark_rotation_days` rotates the key bookmarks are sealed under apart
//! from the tenant keys' `rotate_every_days`.
//!
//! A key's age is its newest generation's, as the key table records it, so
//! each test makes a key old by writing its row back with an earlier time,
//! the server stopped. Each test runs the shipped binary.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use engram_audit::{AuditEvent, KeyRingCipher, open_entry};
use engram_bolt::{Decoder, Pack};
use engram_crypto::{KeyEpoch, KeyId, KeyRow, KeyTable, STABLE_EPOCH, is_column_epoch};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_keystore::FileKeyTable;
use engram_server::auth::BOOKMARK_KEY_REALM;
use engram_server::config::SecurityConfig;
use engram_test_tls::{Stream, pki};

const DAY_MS: u64 = 86_400_000;

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let root = std::env::temp_dir().join(format!("engram-key-periods-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for s in ["conf", "data", "secrets"] {
            std::fs::create_dir_all(root.join(s)).expect("dir");
        }
        Scratch(root)
    }
    fn data(&self) -> PathBuf {
        self.0.join("data")
    }
    fn keystore(&self) -> PathBuf {
        self.0.join("conf/keystore")
    }
    fn verifier(&self, who: &str) -> String {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
            .expect("hash");
        let p = self.0.join("secrets").join(format!("{who}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write");
        format!("'file:{}'", p.display())
    }
    /// A configuration with `[keys]` unlocked by a file, `keys` added to it,
    /// realm 7 served, and two accounts: `tad`, realm 7's administrator, and
    /// `alice`, who is granted what `seed` grants. The server serves TLS, as
    /// a deployment does, and `tad` administers over it with `admin_step_up`
    /// off.
    fn config(&self, keys: &str) -> PathBuf {
        let mut text = format!(
            // One disk on a test machine: the colocation refusal is tested
            // where it is the subject.
            "[auth]\nadmin_step_up = false\n\n{}\n[keys]\nkeystore = '{}'\nunlock_file = '{}'\n\
             allow_colocated_unlock = true\n{keys}\n\n[[namespace]]\nrealm = 7\nnamespace = 1\n",
            pki().tls_section(),
            self.keystore().display(),
            self.0.join("conf/unlock").display(),
        );
        for (who, roles) in [("tad", "[\"tenant_admin:7\"]"), ("alice", "[]")] {
            text.push_str(&format!(
                "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = [7]\nroles = {roles}\n",
                self.verifier(who)
            ));
        }
        let p = self.0.join("conf/engram.toml");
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
        // The operator step after a kill: the dead server's lock.
        let _ = std::fs::remove_file(data.join(engram_store::dirlock::LOCK_FILE));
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
        let line = s.wait_for("listening on", Duration::from_secs(60));
        let addr = line.rsplit("://").next().expect("an address").trim();
        s.addr = addr.parse().expect("the listening address");
        s
    }

    /// The first line containing `needle` the server has said, or says
    /// within `within`: what its boot says, a rotation at the start among
    /// it, comes before `listening on` (ledger L-1631).
    fn wait_for(&mut self, needle: &str, within: Duration) -> String {
        if let Some(l) = self.said.iter().find(|l| l.contains(needle)) {
            return l.clone();
        }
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

    /// Whether any line said so far, or within `within` from now, contains
    /// `needle`.
    fn says_within(&mut self, needle: &str, within: Duration) -> bool {
        self.said.iter().any(|l| l.contains(needle)) || self.next_matching(needle, within).is_some()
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

/// A session logged on as `who`.
fn session(addr: SocketAddr, who: &str) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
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

/// `alice` reads and writes realm 7 and decrypts `salary`; nothing is
/// encrypted yet.
fn seed(srv: &Server) {
    let mut tad = session(srv.addr, "tad");
    for q in [
        "CREATE ROLE payroll FOR REALM 7",
        "GRANT READ ON REALM 7 TO payroll",
        "GRANT WRITE ON REALM 7 TO payroll",
        "GRANT DECRYPT ON GRAPH 7/1 PROPERTIES salary TO payroll",
        "GRANT ROLE payroll TO USER 'alice'",
    ] {
        ok(&mut tad, q);
    }
}

/// The generation a `CREATE COLUMN KEY` reply names.
fn made(rows: &[Vec<Value>]) -> u32 {
    match rows.first().and_then(|r| r.get(1)) {
        Some(Value::Int(g)) => u32::try_from(*g).expect("a generation"),
        other => panic!("a generation: {other:?}"),
    }
}

/// Each encrypted property of graph 7/1, its key, and how many generations
/// the key has, as `SHOW ENCRYPTED PROPERTIES` lists them.
fn generations(tad: &mut Stream) -> Vec<(Value, Value, Value)> {
    ok(tad, "SHOW ENCRYPTED PROPERTIES ON GRAPH 7/1")
        .into_iter()
        .map(|r| (r[1].clone(), r[3].clone(), r[4].clone()))
        .collect()
}

/// Write key `id`'s row back as made `days` days ago, with the server
/// stopped.
fn age(keystore: &Path, id: KeyId, days: u64) {
    let table = FileKeyTable::open(&keystore.with_extension("table")).expect("the key table");
    let Some(KeyRow::Live { wrapped, .. }) = table.get(id).expect("the row") else {
        panic!("{id} is not a live key")
    };
    let at = engram_server::unix_ms() - days * DAY_MS;
    table.put(id, KeyRow::Live { wrapped, created_at_ms: at }).expect("the row written back");
}

/// The newest data generation of `realm` the key table holds.
fn newest(keystore: &Path, realm: Realm) -> KeyEpoch {
    let table = FileKeyTable::open_read_only(&keystore.with_extension("table")).expect("the key table");
    table
        .epochs(realm)
        .expect("epochs")
        .into_iter()
        .filter(|e| *e != STABLE_EPOCH && !is_column_epoch(*e))
        .max()
        .expect("a generation")
}

/// The column generations of `realm` the key table holds, its graphs' and
/// the realm's own.
fn column_generations(keystore: &Path, realm: Realm) -> Vec<u32> {
    let table = FileKeyTable::open_read_only(&keystore.with_extension("table")).expect("the key table");
    table.keys(realm).expect("keys").into_iter().filter(|id| is_column_epoch(id.epoch)).map(|id| id.epoch.0).collect()
}

/// The nonce streams the key table has handed out under `id`, with the
/// server stopped: none until a value is sealed under it.
fn streams_under(keystore: &Path, id: KeyId) -> u32 {
    let table = FileKeyTable::open(&keystore.with_extension("table")).expect("the key table");
    table.reserve_streams(id, 0).expect("its fence").start
}

/// The key events on the audit chain beside `data`, opened under the keys
/// `config` names: `(op, realm, epoch, made by a principal)`.
fn key_events(config: &Path, data: &Path) -> Vec<(String, u32, u32, bool)> {
    let sec = SecurityConfig::load(config).expect("loads");
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the keystore opens");
    let cipher = KeyRingCipher::existing(ring).expect("the audit key is in it");
    let chain = data.with_file_name("data.audit").join("audit.wal");
    let (_, entries, _) = engram_log::Wal::open_anchored(&chain).expect("read the chain");
    entries
        .iter()
        .filter_map(|e| {
            let r = open_entry(&cipher, e).expect("a record opens under the audit key");
            match r.event {
                AuditEvent::Key { op, key_realm, epoch, .. } => Some((op, key_realm.0, epoch, r.actor.is_some())),
                _ => None,
            }
        })
        .collect()
}

#[test]
fn a_column_key_rotates_on_its_configured_period() {
    let d = Scratch::new("column");
    let keystore = d.keystore();
    // Made with no period: a column key rotates by statement alone.
    let config = d.config("");
    let srv = Server::start(&config, &d.data());
    seed(&srv);
    let mut tad = session(srv.addr, "tad");
    let hr = made(&ok(&mut tad, "CREATE COLUMN KEY hr ON GRAPH 7/1"));
    made(&ok(&mut tad, "CREATE COLUMN KEY ops ON GRAPH 7/1"));
    ok(&mut tad, "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr");
    ok(&mut tad, "ALTER PROPERTY badge ON GRAPH 7/1 ENCRYPT WITH KEY ops");
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "CREATE (:P {name: 'ann', salary: 'before', badge: 'B-1'})");
    srv.kill();

    // hr's one generation was made two days ago; ops's today.
    age(&keystore, KeyId::column(Realm(7), Namespace(1), KeyEpoch(hr)), 2);
    let one = vec![(s("badge"), s("ops"), Value::Int(1)), (s("salary"), s("hr"), Value::Int(1))];

    // With no period nothing rotates a column key, however old it is.
    let mut srv = Server::start(&config, &d.data());
    let mut tad = session(srv.addr, "tad");
    assert_eq!(generations(&mut tad), one, "a column key rotated with no period configured");
    assert!(
        !srv.says_within("rotated column key", Duration::from_secs(2)),
        "a column key rotated with no period configured:\n{}",
        srv.said.join("\n")
    );
    srv.kill();

    // A one-day period: the check at the start rotates hr, and leaves ops,
    // whose generation is a day short of it.
    let config = d.config("column_rotation_days = 1");
    let mut srv = Server::start(&config, &d.data());
    let line = srv.wait_for("rotated column key", Duration::from_secs(60));
    assert!(line.contains("column key hr of graph 7/1"), "{line}");
    let mut tad = session(srv.addr, "tad");
    assert_eq!(
        generations(&mut tad),
        vec![(s("badge"), s("ops"), Value::Int(1)), (s("salary"), s("hr"), Value::Int(2))],
        "the overdue key gets one new generation, and the other none"
    );
    // New values seal under the new generation; the old ones keep opening.
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "CREATE (:P {name: 'bob', salary: 'after', badge: 'B-2'})");
    assert_eq!(
        ok(&mut alice, "MATCH (n:P) RETURN n.name, n.salary ORDER BY n.name"),
        vec![vec![s("ann"), s("before")], vec![s("bob"), s("after")]]
    );
    // Each way the schedule says a rotation failed: not made, not installed
    // on its graph, or not on the record.
    for failed in ["was not rotated", "installing it on its graph failed", "did not take its record"] {
        assert!(
            !srv.says_within(failed, Duration::from_millis(500)),
            "a scheduled rotation failed:\n{}",
            srv.said.join("\n")
        );
    }
    srv.kill();

    let columns = column_generations(&keystore, Realm(7));
    assert_eq!(columns.len(), 3, "hr's two generations and ops's one: {columns:?}");
    let new = *columns.iter().max().expect("a generation");
    let _ = std::fs::remove_file(d.data().join(engram_store::dirlock::LOCK_FILE));
    let events = key_events(&config, &d.data());
    assert!(
        events.contains(&("rotate column key".to_string(), 7, new, false)),
        "the scheduled rotation is not on the audit record as the server's own: {events:?}"
    );
    // bob's salary was sealed under the new generation: its graph seals under
    // it, and not only the catalogue names it.
    assert!(
        streams_under(&keystore, KeyId::column(Realm(7), Namespace(1), KeyEpoch(new))) > 0,
        "nothing was sealed under hr's new generation: the rotation never reached its graph"
    );
}

/// The schedule never reseals, which destroys generations and waits for a
/// second principal: a key at the most generations a rotation leaves is not
/// rotated, and the log names it with the reseal that brings it back.
#[test]
fn a_scheduled_rotation_leaves_a_key_at_its_most_generations_and_says_so() {
    let d = Scratch::new("most");
    let keystore = d.keystore();
    let config = d.config("");
    let srv = Server::start(&config, &d.data());
    seed(&srv);
    let mut tad = session(srv.addr, "tad");
    ok(&mut tad, "CREATE COLUMN KEY hr ON GRAPH 7/1");
    ok(&mut tad, "ALTER PROPERTY salary ON GRAPH 7/1 ENCRYPT WITH KEY hr");
    let most = engram_authz::MAX_COLUMN_GENERATIONS - 1;
    let mut newest = 0;
    for _ in 1..most {
        newest = made(&ok(&mut tad, "ROTATE COLUMN KEY hr ON GRAPH 7/1"));
    }
    srv.kill();
    age(&keystore, KeyId::column(Realm(7), Namespace(1), KeyEpoch(newest)), 2);

    let config = d.config("column_rotation_days = 1");
    let mut srv = Server::start(&config, &d.data());
    let line = srv.wait_for("is due its scheduled rotation and was not rotated", Duration::from_secs(60));
    assert!(
        line.contains("column key hr of graph 7/1") && line.contains("ROTATE COLUMN KEY hr ON GRAPH 7/1 RESEAL"),
        "{line}"
    );
    let mut tad = session(srv.addr, "tad");
    assert_eq!(generations(&mut tad), vec![(s("salary"), s("hr"), Value::Int(most as i64))]);
    srv.kill();
}

/// Unset, the bookmark key's period is the tenant keys' and a column key has
/// none; and a configuration that sets neither keeps the digest it had.
#[test]
fn the_periods_default_to_the_tenant_keys_and_to_none() {
    let d = Scratch::new("defaults");
    let load = |more: &str| SecurityConfig::load(&d.config(more)).expect("loads");
    let keys = |more: &str| load(more).keys.expect("keys");
    let k = keys("");
    assert_eq!((k.rotate_every_days, k.bookmark_rotation_days, k.column_rotation_days), (90, 90, 0));
    assert_eq!(keys("rotate_every_days = 30").bookmark_rotation_days, 30);
    let k = keys("rotate_every_days = 30\nbookmark_rotation_days = 7\ncolumn_rotation_days = 180");
    assert_eq!((k.rotate_every_days, k.bookmark_rotation_days, k.column_rotation_days), (30, 7, 180));
    let unset = load("").digest();
    assert_eq!(load("bookmark_rotation_days = 90\ncolumn_rotation_days = 0").digest(), unset);
    assert_ne!(load("column_rotation_days = 1").digest(), unset);
    assert_ne!(load("bookmark_rotation_days = 1").digest(), unset);
}

#[test]
fn the_bookmark_key_rotates_on_its_own_period() {
    let d = Scratch::new("bookmark");
    let keystore = d.keystore();
    let config = d.config("");
    let srv = Server::start(&config, &d.data());
    seed(&srv);
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "CREATE (:P {name: 'ann'})");
    srv.kill();
    let audit_realm = engram_audit::AUDIT_KEY_REALM;
    for realm in [Realm(7), BOOKMARK_KEY_REALM, audit_realm] {
        assert_eq!(newest(&keystore, realm), KeyEpoch(1), "realm {} has one generation", realm.0);
        age(&keystore, KeyId::new(realm, KeyEpoch(1)), 2);
    }

    // The tenant keys every day, the bookmark key never: the tenant's key
    // and the audit trail's rotate, and the bookmarks' does not.
    let config = d.config("rotate_every_days = 1\nbookmark_rotation_days = 0");
    let mut srv = Server::start(&config, &d.data());
    srv.wait_for(&format!("rotated the key of realm {} ", audit_realm.0), Duration::from_secs(60));
    assert!(srv.said.iter().any(|l| l.contains("rotated the key of realm 7 ")), "{}", srv.said.join("\n"));
    let bookmark = format!("rotated the key of realm {} ", BOOKMARK_KEY_REALM.0);
    assert!(
        !srv.says_within(&bookmark, Duration::from_secs(1)),
        "the bookmark key rotated with a period of 0:\n{}",
        srv.said.join("\n")
    );
    srv.kill();
    assert_eq!(newest(&keystore, Realm(7)), KeyEpoch(2));
    assert_eq!(newest(&keystore, BOOKMARK_KEY_REALM), KeyEpoch(1), "the bookmark key rotated with a period of 0");

    // The bookmark key every day, the tenant keys never: an overdue tenant
    // key is left, and the bookmark key rotates.
    age(&keystore, KeyId::new(Realm(7), KeyEpoch(2)), 2);
    let config = d.config("rotate_every_days = 0\nbookmark_rotation_days = 1");
    let mut srv = Server::start(&config, &d.data());
    srv.wait_for(&bookmark, Duration::from_secs(60));
    assert!(
        !srv.says_within("rotated the key of realm 7 ", Duration::from_secs(1)),
        "a tenant key rotated with a period of 0:\n{}",
        srv.said.join("\n")
    );
    srv.kill();
    assert_eq!(newest(&keystore, BOOKMARK_KEY_REALM), KeyEpoch(2));
    assert_eq!(newest(&keystore, Realm(7)), KeyEpoch(2), "a tenant key rotated with a period of 0");
}

/// A server that does not encrypt at rest still seals bookmarks under a key
/// its keystore holds, beside the audit trail's, and rotates it on its
/// period as one that does.
#[test]
fn the_bookmark_key_rotates_on_a_server_that_does_not_encrypt_at_rest() {
    let d = Scratch::new("plaintext");
    let keystore = d.keystore();
    let plaintext = "\n[encryption]\nat_rest = false";
    let config = d.config(plaintext);
    let mut srv = Server::start(&config, &d.data());
    // Logged on once the boot has opened the keystore.
    drop(session(srv.addr, "tad"));
    assert!(
        srv.says_within("encryption.at_rest = false", Duration::from_secs(1)),
        "the control: the server encrypts at rest:\n{}",
        srv.said.join("\n")
    );
    srv.kill();
    assert_eq!(newest(&keystore, BOOKMARK_KEY_REALM), KeyEpoch(1), "the bookmark key is in the keystore");
    age(&keystore, KeyId::new(BOOKMARK_KEY_REALM, KeyEpoch(1)), 2);

    let config = d.config(&format!("bookmark_rotation_days = 1{plaintext}"));
    let mut srv = Server::start(&config, &d.data());
    srv.wait_for(&format!("rotated the key of realm {} ", BOOKMARK_KEY_REALM.0), Duration::from_secs(60));
    srv.kill();
    assert_eq!(newest(&keystore, BOOKMARK_KEY_REALM), KeyEpoch(2));
}
