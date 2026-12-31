#![allow(clippy::disallowed_methods)]
//! OpenBao, end to end (security milestone §6.1–§6.2), against an in-process
//! stand-in: a customer-held key bound by statement, revoked — the realm goes
//! offline and its neighbour does not — and restored, then returned under dual
//! control; a server whose every key OpenBao wraps, across a restart of the
//! shipped binary, its key table's generation recorded in KV with
//! check-and-set, which catches a whole disk rolled back; a local account's
//! verifier read from KV; and a TLS certificate from PKI, renewed before it
//! expires.
//!
//! The cases that need nothing of OpenBao but Transit keys, and the key
//! table's record a server keeps in KV, run against a REAL OpenBao too, when
//! `ENGRAM_TEST_BAO_ADDR` names one, with the variables
//! `engram-bao/tests/live_openbao.rs` reads; otherwise they say SKIP. Each
//! live case's Transit keys — its customers' keys and the server's own — are
//! under a prefix of its own on the live mount, and are deleted when it ends,
//! however it ends, by `engram-bao/tests/support/live_bao.rs`'s guard: the
//! keys the case names, by name, and any other under its prefix that the
//! mount's list shows, which needs `list` on the mount's keys. A server whose
//! every key OpenBao wraps also records its key table's generation in KV
//! version 2 at `<kv>/data/<transit prefix>key-table` (remediation plan
//! L-1225), `<kv>` being the mount `ENGRAM_TEST_BAO_KV` names (`secret` when
//! it is not set), which the case's server is given as its `[keys]
//! anchor_mount`; it is refused at boot, by name, where the token cannot
//! reach the record, and the guard deletes that record by name too. So the four live cases here
//! that start such a server — the shipped server across a restart, the
//! namespace's drop, and the live forms of the removed customer key and of
//! the key table's directory — need the token to create, read and update
//! `<kv>/data/engram-live-*`, and to read and delete
//! `<kv>/metadata/engram-live-*`, besides the Transit keys. A real OpenBao
//! has none of the stand-in's knobs — it cannot be told to refuse one key, go
//! down, answer slowly, lose an answer or show its request log — and these
//! cases ask a live token for nothing but those Transit keys and that KV
//! path, so no case that needs one of those runs live.
//!
//! Live, the stand-in case's own body, as a case named like it with
//! `_on_a_live_openbao` at the end:
//! `a_second_key_custody_request_for_a_realm_is_refused_while_one_is_pending`,
//! `a_customer_key_moved_to_another_realm_in_the_config_is_refused_at_boot`,
//! `a_realm_whose_customer_key_is_no_longer_declared_is_reported_at_boot`,
//! `a_realm_whose_customer_key_is_no_longer_declared_is_not_moved_onto_the_servers_own_key`,
//! `the_rotation_schedule_names_a_realm_it_cannot_rotate_once`,
//! `a_customer_key_removed_from_the_config_is_reported_by_name_at_boot` and
//! `the_key_tables_directory_a_server_makes_for_openbao_is_owner_only`.
//!
//! Live, in a form of its own:
//!
//! - a server whose every key OpenBao wraps, across a restart, at the mount
//!   and under the prefix the file names, over https verified against
//!   `bao.ca`, and a shred under dual control that deletes the realm's Transit
//!   keys: `the_shipped_server_over_a_live_openbao_serves_across_a_restart_and_its_shred_deletes_the_realms_keys`,
//!   and `a_shred_is_a_shred_under_either_custodian_over_the_wire`'s live arm.
//!   Refusing to start with OpenBao down stays on the stand-in;
//! - a namespace's drop, which deletes its Transit key, so that a key table
//!   backed up before it unwraps neither the namespace's own key, nor the key
//!   its values were sealed under, nor a column key of its graph, which the
//!   namespace's Transit key wraps too (remediation plan L-864):
//!   `a_namespace_dropped_through_the_server_takes_its_transit_key_from_a_live_openbao`,
//!   and `engram-bao`'s `a_dropped_namespaces_transit_key_is_deleted_on_a_live_openbao`;
//! - a keystore backup of a realm under a customer-held key, proven through
//!   the live key, and the custodian out of reach:
//!   `custodian_paths_against_a_live_openbao`'s
//!   `verify_backup_proves_customer_held_rows_through_a_live_openbao` and
//!   `a_key_miss_against_a_live_openbao_never_waits_under_a_store_lock`.
//!
//! On the stand-in only, and why:
//!
//! - a customer revoking its key, or OpenBao refusing one — the revoked
//!   realm offline and back, a binding to another realm's key, a rebinding,
//!   a namespace refused at boot, and the keys-unavailable refusals: a
//!   revocation is a policy change the test token cannot make, and the
//!   stand-in's `deny_key` makes it;
//! - a binding that holds up no other realm's, whose rewrap by the right key
//!   is read from the request log, which a real OpenBao does not show a test
//!   token;
//! - OpenBao down or slow, and the request timeout: a real OpenBao cannot be
//!   told to go down or answer slowly;
//! - the key table's record in KV moved by another writer, a write to it
//!   whose answer was lost, and the record deleted: the stand-in's `put_kv`,
//!   `drop_next_answer` and `delete_kv` make them;
//! - KV secrets other than the key table's record, PKI, AppRole and
//!   Kubernetes logins, engines mounted elsewhere, namespaces, and an https
//!   OpenBao refused under the wrong authority: a live token is asked for no
//!   other KV path, and for no PKI or auth mount, and those cases read what
//!   was asked, and where, from the request log.

#[path = "../../engram-bao/tests/support/live_bao.rs"]
mod live_bao;
#[path = "../../engram-bao/tests/support/mock.rs"]
mod mock;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::{AtRest, Store};
use engram_test_tls::{Stream, pki};
use live_bao::{Leftovers, LiveBao};
use mock::MockBao;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-bao-{tag}-{}-{}",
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

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

fn phc() -> String {
    engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash")
}

fn bao_section(bao: &MockBao, d: &Dir) -> String {
    bao_section_every(bao, d, 1)
}

/// [`bao_section`], asking OpenBao about a realm's keys again only every
/// `verify_every_secs`.
fn bao_section_every(bao: &MockBao, d: &Dir, verify_every_secs: u64) -> String {
    format!(
        "[bao]\naddress = \"{}\"\nverify_every_secs = {verify_every_secs}\n[bao.auth]\nmethod = \"token\"\ntoken = {}\n",
        bao.address(),
        d.secret("bao-token", "root")
    )
}

/// The shipped binary's configuration with OpenBao wrapping every key: realm
/// 7's keys are asked about again every `verify_every_secs`, and the audit
/// trail is exported to `conf/audit.jsonl`. The server serves TLS, as a
/// deployment does, and the key administrators work over it with
/// `admin_step_up` off.
fn root_config(bao: &MockBao, d: &Dir, verify_every_secs: u64) -> PathBuf {
    let config = d.p("conf/engram.toml");
    std::fs::create_dir_all(d.p("audit")).expect("dir");
    std::fs::write(
        &config,
        format!(
            "[auth]\nadmin_step_up = false\n{}\n{}\n{}\n[keys]\nkeystore = {}\ncustodian = \"bao\"\n\n\
             [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
             [[namespace]]\nrealm = 7\nnamespace = 1\n",
            accounts(d),
            bao_section_every(bao, d, verify_every_secs),
            pki().tls_section(),
            lit(&d.p("conf/keys")),
            lit(&d.p("audit")),
            lit(&d.p("conf/beacons")),
            lit(&d.p("conf/audit.jsonl")),
        ),
    )
    .expect("config");
    config
}

/// Wait for the audit export to carry `needle`.
fn wait_for_export(d: &Dir, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = std::fs::read_to_string(d.p("conf/audit.jsonl")).unwrap_or_default();
        if text.contains(needle) {
            return text;
        }
        assert!(Instant::now() < deadline, "no {needle} in the audit export:\n{text}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Accounts: key administrators kate and omar, users alice (realm 7) and bob
/// (realm 8), each able to read and write their realm, and tad, realm 7's
/// own administrator.
fn accounts(d: &Dir) -> String {
    let mut t = String::from(
        "[[auth.role]]\nname = \"r7\"\nrealm = 7\n[[auth.role]]\nname = \"r8\"\nrealm = 8\n\
         [[auth.grant]]\nrole = \"r7\"\naction = \"read\"\nresource = \"realm:7\"\n\
         [[auth.grant]]\nrole = \"r7\"\naction = \"write\"\nresource = \"realm:7\"\n\
         [[auth.grant]]\nrole = \"r8\"\naction = \"read\"\nresource = \"realm:8\"\n\
         [[auth.grant]]\nrole = \"r8\"\naction = \"write\"\nresource = \"realm:8\"\n\
         [[namespace]]\nrealm = 8\nnamespace = 1\n",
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

fn serve(sec: SecurityConfig) -> SocketAddr {
    engram_server::bao::connect(&sec).expect("OpenBao");
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let store = Store::with_at_rest(AtRest::new(ring, Arc::new(engram_server::unix_ms)));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (store, Realm(7), Namespace(1)), cfg);
    });
    addr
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

fn code_of(f: &[Value]) -> String {
    field_of(f, "code")
}

fn session_on<S: Read + Write>(mut sock: S, who: &str) -> (u8, S) {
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
    (read_one(&mut sock).0, sock)
}

/// A TLS session with the server at `addr`, verified against the harness's
/// authority.
fn connect(addr: SocketAddr) -> Stream {
    connect_by(|| engram_test_tls::stream(addr))
}

/// The connection `open` makes, tried again until the server answers.
fn connect_by(open: impl Fn() -> std::io::Result<Stream>) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match open() {
            Ok(s) => {
                s.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
                return s;
            }
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("connect: {e}"),
        }
    }
}

fn session(addr: SocketAddr, who: &str) -> Stream {
    let (tag, sock) = session_on(connect(addr), who);
    assert_eq!(tag, 0x70, "{who} logs on");
    sock
}

fn run<S: Read + Write>(sock: &mut S, q: &str) -> Result<Vec<Vec<Value>>, String> {
    run_told(sock, q).map_err(|(code, _)| code)
}

/// [`run`], keeping what a refusal told the client: its code and message.
fn run_told<S: Read + Write>(sock: &mut S, q: &str) -> Result<Vec<Vec<Value>>, (String, String)> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_one(sock);
    if tag != 0x70 {
        let told = (code_of(&f), field_of(&f, "message"));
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
            other => panic!("unexpected 0x{other:02X}"),
        }
    }
}

fn ok<S: Read + Write>(sock: &mut S, q: &str) -> Vec<Vec<Value>> {
    run(sock, q).unwrap_or_else(|c| panic!("{q}: {c}"))
}

/// `q` in an explicit transaction, which must run, then `between`, then
/// COMMIT: what a refusal of the COMMIT told the client.
fn commit_told<S: Read + Write>(sock: &mut S, q: &str, between: impl FnOnce()) -> Result<(), (String, String)> {
    sock.write_all(&msg(0x11, vec![map(&[])])).expect("begin");
    let (tag, f) = read_one(sock);
    assert_eq!(tag, 0x70, "BEGIN: {f:?}");
    if let Err(told) = run_told(sock, q) {
        panic!("{q} in the transaction: {told:?}");
    }
    between();
    sock.write_all(&msg(0x12, vec![])).expect("commit");
    let (tag, f) = read_one(sock);
    if tag != 0x70 {
        let told = (code_of(&f), field_of(&f, "message"));
        sock.write_all(&msg(0x0F, vec![])).expect("reset");
        let _ = read_one(sock);
        return Err(told);
    }
    Ok(())
}

/// A keys-unavailable refusal's message, checked: it says `keys unavailable`
/// and carries a reference, and nothing of what the custodian answered —
/// not OpenBao's method, path, status or errors, which name the custodian's
/// layout and its key. Returns the reference.
fn reference_in(told: &str) -> String {
    assert!(told.contains("keys unavailable"), "the refusal names what is unavailable: {told}");
    let reference: String = told
        .split("reference ")
        .nth(1)
        .unwrap_or("")
        .chars()
        .take_while(char::is_ascii_hexdigit)
        .collect();
    assert!(reference.len() >= 8, "the refusal carries a correlation id: {told}");
    // The reference is random hex, and can spell "403" by chance: it is taken
    // out before the custodian's words are looked for.
    let rest = told.replace(&reference, "");
    for custodian_detail in [
        "OpenBao",
        "transit",
        "encrypt",
        "decrypt",
        "engram-realm-7",
        "POST",
        "403",
        "permission denied",
    ] {
        assert!(
            !rest.contains(custodian_detail),
            "the client was told the custodian's {custodian_detail:?}: {told}"
        );
    }
    reference
}

const UNAVAILABLE: &str = "Neo.TransientError.General.DatabaseUnavailable";

// ─── The stand-in, or a live OpenBao ────────────────────────────────────────

/// The Transit keys a server of these cases makes under `prefix` when
/// OpenBao wraps its own keys: realm 7's and 8's and their namespace 1's, and
/// its own realms' whatever its tenants write — the system realm's and its
/// catalogue namespace's, the bookmark key's, and the audit trail's. A live
/// case's guard deletes each by name, so a token that may not list the mount
/// leaves none of them.
fn server_transit_keys(prefix: &str) -> Vec<String> {
    let system = engram_authz::SYSTEM_REALM.0;
    live_bao::per_realm(
        prefix,
        &[7, 8, system, engram_server::auth::BOOKMARK_KEY_REALM.0, engram_audit::AUDIT_KEY_REALM.0],
        &[(7, 1), (8, 1), (system, engram_authz::AUTHZ_NS.0)],
    )
}

/// Where a case that needs nothing of OpenBao but Transit runs: the in-process
/// stand-in, or a live OpenBao. Live, every Transit key the case makes — a
/// customer's, and the server's own — is on the live mount under a prefix of
/// the case's own, `engram-live-<pid>-<tag>-`, which the test policy reaches,
/// and is deleted when the case ends, however it ends.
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

    /// The live OpenBao, if one is named, the case's keys under its `tag`.
    /// Each of `customers`' keys, as the stand-in names them, and each a
    /// server of the case makes for its own realms is deleted by name when
    /// the case ends.
    fn live(tag: &str, customers: &[&str]) -> Option<Transit> {
        let bao = live_bao::from_env()?;
        let prefix = format!("engram-live-{}-{tag}-", std::process::id());
        let mut named: Vec<String> = customers.iter().map(|k| format!("{prefix}{k}")).collect();
        named.extend(server_transit_keys(&format!("{prefix}engram-realm-")));
        // A server of the case whose every key OpenBao wraps records its key
        // table's generation beside its Transit keys (L-1225).
        let anchor = engram_server::at_rest::key_table_anchor_path(&bao.kv, &format!("{prefix}engram-realm-"));
        let _leftovers = bao.leftovers(&prefix, &named).and_secrets(&[anchor]);
        Some(Transit::Live {
            bao: Box::new(bao),
            prefix,
            _leftovers,
        })
    }

    /// Transit key `name` here: as named on the stand-in, under the case's
    /// prefix on a live OpenBao.
    fn key(&self, name: &str) -> String {
        match self {
            Transit::StandIn(_) => name.to_string(),
            Transit::Live { prefix, .. } => format!("{prefix}{name}"),
        }
    }

    /// Make Transit key `name`, as a tenant makes its own.
    fn create_key(&self, name: &str) {
        match self {
            Transit::StandIn(bao) => bao.create_key(name),
            Transit::Live { bao, .. } => bao.create_key(&self.key(name)),
        }
    }

    /// The `[bao]` section that connects a server to it.
    fn section(&self, d: &Dir) -> String {
        match self {
            Transit::StandIn(bao) => bao_section(bao, d),
            Transit::Live { bao, .. } => bao.section(),
        }
    }

    /// The declaration of customer-held key `name`, Transit key `key` here,
    /// held for `realm`.
    fn tenant(&self, name: &str, key: &str, realm: u32) -> String {
        let mut t = format!("[[keys.tenant]]\nname = \"{name}\"\nkey = \"{}\"\nrealm = {realm}\n", self.key(key));
        if let Transit::Live { bao, .. } = self {
            t.push_str(&format!("mount = \"{}\"\n", bao.mount));
        }
        t
    }

    /// The `[keys]` section of a server whose own keys this OpenBao's Transit
    /// wraps, its key table beside `keystore`. Live, the server's Transit keys
    /// are `<prefix>engram-realm-<realm>`, on the live mount.
    fn server_keys(&self, keystore: &Path) -> String {
        let mut t = format!("[keys]\nkeystore = {}\ncustodian = \"bao\"\n", lit(keystore));
        if let Transit::Live { bao, prefix, .. } = self {
            t.push_str(&format!(
                "transit_mount = \"{}\"\ntransit_prefix = \"{prefix}engram-realm-\"\n{}",
                bao.mount,
                bao.anchor_line()
            ));
        }
        t
    }

    /// [`with_tenant_keys`], connected to this OpenBao.
    fn with_tenant_keys(&self, d: &Dir, keys: &str) -> SecurityConfig {
        tenant_keys_config(&self.section(d), d, keys)
    }
}

// ─── The tests ──────────────────────────────────────────────────────────────

#[test]
fn a_customer_held_key_takes_only_its_realm_offline_when_revoked_and_back_when_restored() {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.create_key("acme-key");
    let d = Dir::new("hyok");
    // The server serves TLS, and the key administrators work over it.
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nadmin_step_up = false\n{}\n{}\n{}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n[[keys.tenant]]\nname = \"acme\"\nkey = \"acme-key\"\nrealm = 7\n",
        accounts(&d),
        bao_section(&bao, &d),
        pki().tls_section(),
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
    ))
    .expect("parses");
    let addr = serve(sec);
    let mut alice = session(addr, "alice");
    let mut bob = session(addr, "bob");
    ok(&mut alice, "CREATE (:Acme {v: 'held by the customer'})");
    ok(&mut bob, "CREATE (:Other {v: 'held by the server'})");

    let mut kate = session(addr, "kate");
    assert_eq!(
        run(&mut kate, "BIND REALM 7 KEYS TO 'nobody'").err().as_deref(),
        Some("Neo.ClientError.Statement.SemanticError"),
        "an unconfigured key is refused"
    );
    let rows = ok(&mut kate, "BIND REALM 7 KEYS TO 'acme'");
    assert_eq!(rows[0][1], s("bao:acme"));
    assert!(bao.log().iter().any(|l| l == "POST transit/encrypt/acme-key"), "rewrapped by the customer's key");
    assert_eq!(ok(&mut alice, "MATCH (n:Acme) RETURN n.v"), vec![vec![s("held by the customer")]]);

    // The customer revokes this server's access: within the verification
    // interval, realm 7 refuses — and realm 8 does not notice.
    bao.deny_key("acme-key", true);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match run(&mut alice, "MATCH (n:Acme) RETURN n.v") {
            Ok(_) => {
                assert!(Instant::now() < deadline, "the revoked key kept serving");
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(code) => {
                assert_eq!(code, UNAVAILABLE);
                break;
            }
        }
    }
    assert_eq!(ok(&mut bob, "MATCH (n:Other) RETURN n.v"), vec![vec![s("held by the server")]]);
    ok(&mut bob, "CREATE (:Other {v: 'still writing'})");

    // Restored: the realm is back, with its data.
    bao.deny_key("acme-key", false);
    assert_eq!(ok(&mut alice, "MATCH (n:Acme) RETURN n.v"), vec![vec![s("held by the customer")]]);

    // Taking the keys back ends the customer's power over its realm, so it
    // needs two key administrators.
    let rows = ok(&mut kate, "UNBIND REALM 7 KEYS");
    assert_eq!(rows[0][1], s("pending"));
    let Value::Str(id) = rows[0][0].clone() else {
        panic!("a request id");
    };
    assert!(run(&mut kate, &format!("APPROVE REQUEST '{id}'")).is_err(), "not by the requester");
    let mut omar = session(addr, "omar");
    ok(&mut omar, &format!("APPROVE REQUEST '{id}'"));
    bao.deny_key("acme-key", true);
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(
        ok(&mut alice, "MATCH (n:Acme) RETURN n.v"),
        vec![vec![s("held by the customer")]],
        "back under the server's own keys, the customer's revocation no longer reaches the realm"
    );
}

/// A configuration serving `accounts`, with the customer-held keys `keys`
/// declared under `[[keys.tenant]]`. The server serves TLS, as a deployment
/// does, and the key administrators work over it with `admin_step_up` off.
fn with_tenant_keys(bao: &MockBao, d: &Dir, keys: &str) -> SecurityConfig {
    tenant_keys_config(&bao_section(bao, d), d, keys)
}

/// [`with_tenant_keys`], connected to OpenBao by `section`.
fn tenant_keys_config(section: &str, d: &Dir, keys: &str) -> SecurityConfig {
    SecurityConfig::parse(&format!(
        "[auth]\nadmin_step_up = false\n{}\n{section}\n{}\n[keys]\nkeystore = {}\nunlock_file = {}\n{keys}",
        accounts(d),
        pki().tls_section(),
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
    ))
    .expect("parses")
}

/// A customer-held key is one tenant's (remediation plan M11): its
/// declaration names the realm it holds, and `BIND REALM r KEYS TO 'name'`
/// refuses a key declared for another realm — which would hand one tenant's
/// power to take a realm offline to another, and put a realm under a key
/// its own tenant does not hold.
#[test]
fn a_realm_is_bound_only_to_its_own_customer_key() {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.create_key("acme-key");
    bao.create_key("globex-key");
    let d = Dir::new("own-key");
    let keys = "[[keys.tenant]]\nname = \"acme\"\nkey = \"acme-key\"\nrealm = 7\n\
                [[keys.tenant]]\nname = \"globex\"\nkey = \"globex-key\"\nrealm = 8\n";
    let addr = serve(with_tenant_keys(&bao, &d, keys));
    let mut alice = session(addr, "alice");
    let mut bob = session(addr, "bob");
    ok(&mut alice, "CREATE (:Acme {v: 'seven'})");
    ok(&mut bob, "CREATE (:Globex {v: 'eight'})");

    let mut kate = session(addr, "kate");
    for (q, key) in [("BIND REALM 8 KEYS TO 'acme'", "acme"), ("BIND REALM 7 KEYS TO 'globex'", "globex")] {
        let (code, told) = run_told(&mut kate, q).expect_err("a key declared for another realm was bound");
        assert_eq!(code, "Neo.ClientError.Statement.SemanticError", "{q}: {told}");
        assert!(told.contains(key) && told.contains("realm"), "the refusal names the key and its realm: {told}");
    }
    assert!(
        !bao.log().iter().any(|l| l.starts_with("POST transit/encrypt/")),
        "nothing was rewrapped: {:?}",
        bao.log()
    );
    // Each realm under its own tenant's key.
    assert_eq!(ok(&mut kate, "BIND REALM 7 KEYS TO 'acme'")[0][1], s("bao:acme"));
    assert_eq!(ok(&mut kate, "BIND REALM 8 KEYS TO 'globex'")[0][1], s("bao:globex"));
    assert_eq!(ok(&mut alice, "MATCH (n:Acme) RETURN n.v"), vec![vec![s("seven")]]);
    assert_eq!(ok(&mut bob, "MATCH (n:Globex) RETURN n.v"), vec![vec![s("eight")]]);
    // One customer revoking its key takes its own realm offline, not the
    // other's.
    bao.deny_key("acme-key", true);
    let deadline = Instant::now() + Duration::from_secs(15);
    while run(&mut alice, "MATCH (n:Acme) RETURN n.v").is_ok() {
        assert!(Instant::now() < deadline, "the revoked key kept serving");
        std::thread::sleep(Duration::from_millis(250));
    }
    assert_eq!(ok(&mut bob, "MATCH (n:Globex) RETURN n.v"), vec![vec![s("eight")]]);

    // A declaration that names no realm is refused when it is read.
    let unnamed = SecurityConfig::parse(&format!(
        "{}\n[keys]\nkeystore = {}\nunlock_file = {}\n[[keys.tenant]]\nname = \"acme\"\nkey = \"acme-key\"\n",
        bao_section(&bao, &d),
        lit(&d.p("conf/keystore2")),
        lit(&d.p("conf/unlock2")),
    ));
    let told = match unnamed {
        Ok(_) => panic!("a customer-held key naming no realm was accepted"),
        Err(e) => e.to_string(),
    };
    assert!(told.contains("realm"), "{told}");
}

/// Moving a realm from one customer-held key to another ends the first
/// key's power over the realm, as `UNBIND REALM … KEYS` does, so it waits for
/// a second key administrator too (remediation plan M11). The first binding
/// — from the server's own keys to the tenant's — gives the tenant power and
/// takes none, and runs at once.
#[test]
fn rebinding_a_customer_held_realm_waits_for_a_second_key_administrator() {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.create_key("acme-key");
    bao.create_key("acme-next-key");
    let d = Dir::new("rebind");
    let keys = "[[keys.tenant]]\nname = \"acme\"\nkey = \"acme-key\"\nrealm = 7\n\
                [[keys.tenant]]\nname = \"acme-next\"\nkey = \"acme-next-key\"\nrealm = 7\n";
    let addr = serve(with_tenant_keys(&bao, &d, keys));
    let mut alice = session(addr, "alice");
    ok(&mut alice, "CREATE (:Acme {v: 'seven'})");
    let mut kate = session(addr, "kate");
    assert_eq!(ok(&mut kate, "BIND REALM 7 KEYS TO 'acme'")[0][1], s("bao:acme"), "the first binding runs at once");

    let rows = ok(&mut kate, "BIND REALM 7 KEYS TO 'acme-next'");
    assert_eq!(rows[0][1], s("pending"), "one key administrator moved a realm off its customer's key: {rows:?}");
    let Value::Str(id) = rows[0][0].clone() else {
        panic!("a request id: {rows:?}");
    };
    assert!(
        !bao.log().iter().any(|l| l == "POST transit/encrypt/acme-next-key"),
        "nothing moves until a second key administrator approves"
    );
    assert_eq!(ok(&mut alice, "MATCH (n:Acme) RETURN n.v"), vec![vec![s("seven")]]);
    assert!(run(&mut kate, &format!("APPROVE REQUEST '{id}'")).is_err(), "not by the requester");
    let mut omar = session(addr, "omar");
    assert_eq!(ok(&mut omar, &format!("APPROVE REQUEST '{id}'"))[0][1], s("executed"));
    assert!(bao.log().iter().any(|l| l == "POST transit/encrypt/acme-next-key"), "rewrapped by the new key");
    assert_eq!(ok(&mut alice, "MATCH (n:Acme) RETURN n.v"), vec![vec![s("seven")]]);
    // Now held by the new key alone: revoking the old one changes nothing.
    bao.deny_key("acme-key", true);
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(ok(&mut alice, "MATCH (n:Acme) RETURN n.v"), vec![vec![s("seven")]]);
    // Binding it to the key it is under already is nothing to approve.
    assert!(ok(&mut kate, "BIND REALM 7 KEYS TO 'acme-next'").is_empty(), "already bound: nothing to do");
    assert!(
        !ok(&mut omar, "SHOW REQUESTS").iter().any(|r| r[1] == s("BIND REALM 7 KEYS TO 'acme-next'")),
        "a binding to the key already held is not a request"
    );
}

/// One change of who holds a realm's keys waits for approval at a time
/// (remediation plan M11): an `UNBIND REALM … KEYS` and a move to another
/// customer-held key of the same realm, both pending, would each be approved
/// in turn and the last one would win — so the second is refused, naming the
/// first, until the first is approved or expires. Another realm's requests
/// are its own.
#[test]
fn a_second_key_custody_request_for_a_realm_is_refused_while_one_is_pending() {
    one_key_custody_request_at_a_time(&Transit::stand_in());
}

#[test]
fn a_second_key_custody_request_for_a_realm_is_refused_while_one_is_pending_on_a_live_openbao() {
    if let Some(t) = Transit::live("custody", &["acme-key", "acme-next-key", "globex-key"]) {
        one_key_custody_request_at_a_time(&t);
    }
}

fn one_key_custody_request_at_a_time(t: &Transit) {
    for key in ["acme-key", "acme-next-key", "globex-key"] {
        t.create_key(key);
    }
    let d = Dir::new("one-custody-request");
    let keys = [
        t.tenant("acme", "acme-key", 7),
        t.tenant("acme-next", "acme-next-key", 7),
        t.tenant("globex", "globex-key", 8),
    ]
    .concat();
    let addr = serve(t.with_tenant_keys(&d, &keys));
    let mut alice = session(addr, "alice");
    let mut bob = session(addr, "bob");
    ok(&mut alice, "CREATE (:Acme {v: 'seven'})");
    ok(&mut bob, "CREATE (:Globex {v: 'eight'})");
    let mut kate = session(addr, "kate");
    let mut omar = session(addr, "omar");
    assert_eq!(ok(&mut kate, "BIND REALM 7 KEYS TO 'acme'")[0][1], s("bao:acme"));
    assert_eq!(ok(&mut kate, "BIND REALM 8 KEYS TO 'globex'")[0][1], s("bao:globex"));
    let pending_id = |rows: Vec<Vec<Value>>| match (rows[0][0].clone(), rows[0][1].clone()) {
        (Value::Str(id), Value::Str(status)) if status == "pending" => id,
        other => panic!("not a pending request: {other:?}"),
    };

    // An unbind pending: a move to another key of the same realm is refused.
    let unbind = pending_id(ok(&mut kate, "UNBIND REALM 7 KEYS"));
    let (code, told) = run_told(&mut kate, "BIND REALM 7 KEYS TO 'acme-next'")
        .expect_err("a second key-custody request for realm 7 was taken while one was pending");
    assert_eq!(code, "Neo.ClientError.Statement.SemanticError", "{told}");
    assert!(told.contains(&unbind), "the refusal names the request already pending: {told}");
    // Another realm's are its own.
    let other = pending_id(ok(&mut omar, "UNBIND REALM 8 KEYS"));
    assert!(
        !ok(&mut omar, "SHOW REQUESTS").iter().any(|r| r[1] == s("BIND REALM 7 KEYS TO 'acme-next'")),
        "the refused request was recorded anyway"
    );
    ok(&mut omar, &format!("APPROVE REQUEST '{unbind}'"));
    ok(&mut kate, &format!("APPROVE REQUEST '{other}'"));

    // And the other way round: a move pending, an unbind is refused.
    assert_eq!(ok(&mut kate, "BIND REALM 7 KEYS TO 'acme'")[0][1], s("bao:acme"));
    let rebind = pending_id(ok(&mut kate, "BIND REALM 7 KEYS TO 'acme-next'"));
    let (code, told) = run_told(&mut omar, "UNBIND REALM 7 KEYS")
        .expect_err("an unbind of realm 7 was taken while a move of its keys was pending");
    assert_eq!(code, "Neo.ClientError.Statement.SemanticError", "{told}");
    assert!(told.contains(&rebind), "the refusal names the request already pending: {told}");
    assert_eq!(ok(&mut omar, &format!("APPROVE REQUEST '{rebind}'"))[0][1], s("executed"));
    assert_eq!(ok(&mut alice, "MATCH (n:Acme) RETURN n.v"), vec![vec![s("seven")]]);
}

/// Which customer-held key holds a realm is recovered at boot from the key
/// table, not from the configuration — so a `[[keys.tenant]]` declaration
/// edited to name another realm would leave the realm under that key, and
/// its tenant with power over a realm not its own. The boot refuses it, by
/// name, and serves again once the key is declared for its realm
/// (remediation plan M11).
#[test]
fn a_customer_key_moved_to_another_realm_in_the_config_is_refused_at_boot() {
    a_customer_key_moved_to_another_realm(&Transit::stand_in());
}

#[test]
fn a_customer_key_moved_to_another_realm_in_the_config_is_refused_at_boot_on_a_live_openbao() {
    if let Some(t) = Transit::live("moved", &["acme-key"]) {
        a_customer_key_moved_to_another_realm(&t);
    }
}

fn a_customer_key_moved_to_another_realm(t: &Transit) {
    t.create_key("acme-key");
    let d = Dir::new("moved-key");
    let declared = |realm: u32| t.with_tenant_keys(&d, &t.tenant("acme", "acme-key", realm));
    let open = |sec: &SecurityConfig| {
        engram_server::bao::connect(sec).expect("OpenBao");
        engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None)
    };
    // Realm 7 under its tenant's key, as BIND REALM 7 KEYS TO 'acme' puts it.
    {
        let ring = open(&declared(7)).expect("the ring");
        let acme = ring.custodian_by_name("bao:acme").expect("the customer's key is registered");
        ring.bind_realm(Realm(7), acme);
        ring.provision(Realm(7), 1).expect("realm 7's key, wrapped by its tenant's");
    }
    let told = open(&declared(8)).err().expect("a realm was served under a key now declared for another realm");
    assert!(
        told.contains("\"acme\"") && told.contains("realm 7") && told.contains("realm 8"),
        "the refusal names the key, the realm it holds and the realm it is declared for: {told}"
    );
    open(&declared(7)).expect("declared for its realm again, the realm is served");
}

/// The counter of realms held by a customer-held key the configuration no
/// longer declares.
const UNDECLARED: &str = "server.a realm's customer-held key is no longer declared";

/// A `[[keys.tenant]]` declaration removed from the configuration leaves the
/// realm its key holds under it — which key holds a realm is read from the
/// key table — with nothing to unwrap the realm's keys. The boot is not
/// refused for it, since that would stop every other tenant too: the realm is
/// counted, and its keys are refused while its neighbour's open (remediation
/// plan M11, the R4 review's F184).
#[test]
fn a_realm_whose_customer_key_is_no_longer_declared_is_reported_at_boot() {
    an_undeclared_customer_key_is_reported(&Transit::stand_in());
}

#[test]
fn a_realm_whose_customer_key_is_no_longer_declared_is_reported_at_boot_on_a_live_openbao() {
    if let Some(t) = Transit::live("undeclared", &["acme-key"]) {
        an_undeclared_customer_key_is_reported(&t);
    }
}

fn an_undeclared_customer_key_is_reported(t: &Transit) {
    t.create_key("acme-key");
    let d = Dir::new("undeclared-key");
    let open = |sec: &SecurityConfig| {
        engram_server::bao::connect(sec).expect("OpenBao");
        engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None)
    };
    // Realm 7 under its tenant's key, realm 8 under the server's own.
    {
        let ring = open(&t.with_tenant_keys(&d, &t.tenant("acme", "acme-key", 7))).expect("the ring");
        let acme = ring.custodian_by_name("bao:acme").expect("the customer's key is registered");
        ring.bind_realm(Realm(7), acme);
        ring.provision(Realm(7), 1).expect("realm 7's key, wrapped by its tenant's");
        ring.provision(Realm(8), 1).expect("realm 8's key, wrapped by the server's");
    }
    let (opened, trace) = engram_observe::with_trace(|| open(&t.with_tenant_keys(&d, "")));
    let ring = opened.expect("a customer-held key removed from the configuration refused the boot of every tenant");
    assert_eq!(
        trace.counters().get(UNDECLARED).copied(),
        Some(1),
        "the realm left under a key no longer declared was not counted: {:?}",
        trace.counters()
    );
    assert!(
        matches!(
            ring.key(engram_crypto::KeyId::new(Realm(7), engram_crypto::KeyEpoch(1))),
            Err(engram_crypto::KeyError::Unavailable { .. })
        ),
        "realm 7's keys opened with no custodian to unwrap them"
    );
    ring.sealer(Realm(8)).expect("the neighbour's keys open");
}

/// The counter of realms a start names as served with a key off their
/// binding.
const OFF_ITS_BINDING: &str = "server.a realm with a key off its binding was named at a start";

/// A start names, in a warning and a counter, a realm it serves with a key
/// under another key than the one the realm is bound to — what a failed
/// change of its keys leaves, the failure's refusal forgotten by the restart
/// (L-1931). The boot binds each realm by its current generation, so realm
/// 7, its first generation under the server's own keys and its current one
/// under its tenant's, is served on its tenant's key with the first off it;
/// realm 8, every key under the server's, is not named. Driven through the
/// boot's own ring, `open_ring`: the naming was tested on a ring alone, and a
/// boot that no longer named anything went unnoticed.
#[test]
fn a_start_names_a_realm_served_with_a_key_off_its_binding() {
    a_key_off_its_binding_is_named_at_a_start(&Transit::stand_in());
}

#[test]
fn a_start_names_a_realm_served_with_a_key_off_its_binding_on_a_live_openbao() {
    if let Some(t) = Transit::live("off-binding", &["acme-key"]) {
        a_key_off_its_binding_is_named_at_a_start(&t);
    }
}

fn a_key_off_its_binding_is_named_at_a_start(t: &Transit) {
    t.create_key("acme-key");
    let d = Dir::new("off-binding");
    let open = |sec: &SecurityConfig| {
        engram_server::bao::connect(sec).expect("OpenBao");
        engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None)
    };
    let declared = || t.with_tenant_keys(&d, &t.tenant("acme", "acme-key", 7));
    {
        let ring = open(&declared()).expect("the ring");
        ring.provision(Realm(7), 1).expect("realm 7's first key, wrapped by the server's");
        ring.provision(Realm(8), 1).expect("realm 8's key, wrapped by the server's");
        let acme = ring.custodian_by_name("bao:acme").expect("the customer's key is registered");
        ring.bind_realm(Realm(7), acme);
        ring.rotate(Realm(7), 2).expect("realm 7's next generation, wrapped by its tenant's");
    }
    // The warning itself, which the boot's loop logs (ledger L-2039): the
    // counter beside it is counted where the line is made, so a start that
    // counted the realm and logged nothing held the counter alone.
    let named = |l: &str| l.contains("realm 7 is bound to") && l.contains("BIND REALM 7 KEYS TO \"acme\" moves the key back");
    let said_before = logged_where(named).len();
    let (opened, trace) = engram_observe::with_trace(|| open(&declared()));
    let said = logged_where(named);
    assert!(
        said.len() > said_before,
        "a start served realm 7 with a key off its binding to acme and logged no warning naming it and the change \
         that moves it back: {said:?}"
    );
    let ring = opened.expect("a realm with a key off its binding refused the boot of every tenant");
    assert_eq!(ring.custodian_name(Realm(7)), "bao:acme", "the fixture: the start binds realm 7 to its tenant's key");
    assert_eq!(
        trace.counters().get(OFF_ITS_BINDING).copied(),
        Some(1),
        "a start served realm 7 with a key under the server's own keys, off its binding to acme, and did not name it: \
         {:?}",
        trace.counters()
    );
    ring.sealer(Realm(7)).expect("realm 7 is served where it is bound");
    ring.sealer(Realm(8)).expect("the neighbour's keys open");
}

/// A realm under a customer-held key the configuration no longer declares is
/// bound to no custodian, so the server's own would wrap a key made for it:
/// a rotation — the schedule's, or a restored table's settling — would move
/// the realm off its tenant's key without the second key administrator
/// `UNBIND REALM … KEYS` waits for, and the next boot would have nothing to
/// report. No key is made for the realm until its key is declared again, and
/// then it is its tenant's still (the R4 review's F184).
#[test]
fn a_realm_whose_customer_key_is_no_longer_declared_is_not_moved_onto_the_servers_own_key() {
    an_undeclared_customer_key_keeps_its_realm(&Transit::stand_in());
}

#[test]
fn a_realm_whose_customer_key_is_no_longer_declared_is_not_moved_onto_the_servers_own_key_on_a_live_openbao() {
    if let Some(t) = Transit::live("unmoved", &["acme-key"]) {
        an_undeclared_customer_key_keeps_its_realm(&t);
    }
}

fn an_undeclared_customer_key_keeps_its_realm(t: &Transit) {
    t.create_key("acme-key");
    let d = Dir::new("unmoved-key");
    let open = |sec: &SecurityConfig| {
        engram_server::bao::connect(sec).expect("OpenBao");
        engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None)
    };
    let declared = || t.with_tenant_keys(&d, &t.tenant("acme", "acme-key", 7));
    {
        let ring = open(&declared()).expect("the ring");
        let acme = ring.custodian_by_name("bao:acme").expect("the customer's key is registered");
        ring.bind_realm(Realm(7), acme);
        ring.provision(Realm(7), 1).expect("realm 7's key, wrapped by its tenant's");
        ring.provision(Realm(8), 1).expect("realm 8's key, wrapped by the server's");
    }
    {
        let ring = open(&t.with_tenant_keys(&d, "")).expect("the ring");
        let told = ring
            .rotate(Realm(7), 2)
            .expect_err("a realm under a key no longer declared was rotated onto the server's own key");
        assert!(
            matches!(told, engram_crypto::KeyError::Unavailable { .. }) && told.to_string().contains("bao:acme"),
            "the refusal names the key that holds the realm: {told}"
        );
        assert!(
            ring.namespace_key(Realm(7), Namespace(2), 2).is_err(),
            "a namespace's key for the realm was made under the server's own key"
        );
        ring.rotate(Realm(8), 2).expect("the neighbour rotates");
    }
    let ring = open(&declared()).expect("declared again, the realm is served");
    assert_eq!(ring.custodian_name(Realm(7)), "bao:acme", "the realm left its tenant's key");
    ring.rotate(Realm(7), 3).expect("it rotates under its tenant's key");
    assert_eq!(ring.custodian_name(Realm(7)), "bao:acme");
}

/// A realm under a customer-held key the configuration no longer declares
/// holds up no other tenant's key custody: binding another realm to its own
/// tenant's key rewraps that realm's keys, and leaves alone the realm whose
/// keys nothing can unwrap (the R4 review's F184).
#[test]
fn a_realm_whose_customer_key_is_no_longer_declared_holds_up_no_other_realms_binding() {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.create_key("acme-key");
    bao.create_key("globex-key");
    let d = Dir::new("other-binding");
    {
        let sec = with_tenant_keys(&bao, &d, "[[keys.tenant]]\nname = \"acme\"\nkey = \"acme-key\"\nrealm = 7\n");
        engram_server::bao::connect(&sec).expect("OpenBao");
        let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the ring");
        let acme = ring.custodian_by_name("bao:acme").expect("the customer's key is registered");
        ring.bind_realm(Realm(7), acme);
        ring.provision(Realm(7), 1).expect("realm 7's key, wrapped by its tenant's");
    }
    // acme's declaration removed; globex's, for realm 8, added.
    let addr = serve(with_tenant_keys(
        &bao,
        &d,
        "[[keys.tenant]]\nname = \"globex\"\nkey = \"globex-key\"\nrealm = 8\n",
    ));
    let mut bob = session(addr, "bob");
    ok(&mut bob, "CREATE (:Globex {v: 'eight'})");
    let mut kate = session(addr, "kate");
    let bound = run_told(&mut kate, "BIND REALM 8 KEYS TO 'globex'")
        .unwrap_or_else(|(code, told)| panic!("realm 7's undeclared key held up realm 8's binding: {code}: {told}"));
    assert_eq!(bound[0][1], s("bao:globex"));
    assert!(bao.log().iter().any(|l| l == "POST transit/encrypt/globex-key"), "rewrapped by globex's key");
    assert_eq!(ok(&mut bob, "MATCH (n:Globex) RETURN n.v"), vec![vec![s("eight")]]);
}

/// A row a realm left under a customer-held key the configuration no longer
/// declares holds up no other realm's binding, whichever of the realm's
/// generations it is (the R4 review's F184, and its follow-up): here an
/// older one, the realm's current key the server's — as an `UNBIND` whose
/// rewrap a stop cut short leaves it. The realm was not taken for one its
/// undeclared key holds, since its current key is the server's, and the
/// rewrap of every realm a binding made stopped at that row, so every
/// tenant's `BIND` and `UNBIND REALM … KEYS` failed. A binding rewraps the
/// realm it moves, and no other.
#[test]
fn a_row_left_under_an_undeclared_key_holds_up_no_other_realms_binding() {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.create_key("acme-key");
    bao.create_key("globex-key");
    let d = Dir::new("left-row");
    {
        let sec = with_tenant_keys(&bao, &d, "[[keys.tenant]]\nname = \"acme\"\nkey = \"acme-key\"\nrealm = 7\n");
        engram_server::bao::connect(&sec).expect("OpenBao");
        let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the ring");
        let acme = ring.custodian_by_name("bao:acme").expect("the customer's key is registered");
        ring.bind_realm(Realm(7), acme);
        ring.provision(Realm(7), 1).expect("realm 7's first key, wrapped by its tenant's");
        // Back under the server's own key, the rewrap cut short: the next
        // generation is the server's, the first still the tenant's.
        ring.unbind_realm(Realm(7));
        ring.rotate(Realm(7), 2).expect("realm 7's next generation, wrapped by the server's");
    }
    // acme's declaration removed; globex's, for realm 8, added.
    let addr = serve(with_tenant_keys(
        &bao,
        &d,
        "[[keys.tenant]]\nname = \"globex\"\nkey = \"globex-key\"\nrealm = 8\n",
    ));
    let mut bob = session(addr, "bob");
    ok(&mut bob, "CREATE (:Globex {v: 'eight'})");
    let mut kate = session(addr, "kate");
    let bound = run_told(&mut kate, "BIND REALM 8 KEYS TO 'globex'")
        .unwrap_or_else(|(code, told)| panic!("realm 7's row under its undeclared key held up realm 8's binding: {code}: {told}"));
    assert_eq!(bound[0][1], s("bao:globex"));
    assert!(bao.log().iter().any(|l| l == "POST transit/encrypt/globex-key"), "rewrapped by globex's key");
    assert_eq!(ok(&mut bob, "MATCH (n:Globex) RETURN n.v"), vec![vec![s("eight")]]);
}

/// Every line the servers of this binary log once [`logged`] is first asked
/// for, kept for a test to read and written to stderr as well: one sink for
/// the process, so tests that read it run side by side, each reading the
/// lines that name its own realm.
#[derive(Default)]
struct Logged(std::sync::Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Logged {
    fn log(&self, _level: engram_observe::log::Level, line: &str) {
        eprintln!("{line}");
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// The process's sink, installed on first use.
fn logged() -> Arc<Logged> {
    static SINK: std::sync::OnceLock<Arc<Logged>> = std::sync::OnceLock::new();
    Arc::clone(SINK.get_or_init(|| {
        let sink = Arc::new(Logged::default());
        engram_observe::log::set_sink(Some(Arc::clone(&sink) as Arc<dyn engram_observe::log::LogSink>));
        sink
    }))
}

/// The lines logged so far that `holds` is true of.
fn logged_where(holds: impl Fn(&str) -> bool) -> Vec<String> {
    logged().0.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|l| holds(l)).cloned().collect()
}

/// The rotation schedule names a realm it cannot rotate once, and leaves it
/// out of every check after (the R4 review's F184, and its follow-up): a
/// realm whose keys a customer-held key the configuration no longer declares
/// holds is rotated by nothing, since the server's own key would wrap the new
/// generation and move the realm off its tenant's key, and the key is
/// declared again only by a restart. The schedule warned that its rotation
/// failed at every check — every hour — saying nothing new after the first.
#[test]
fn the_rotation_schedule_names_a_realm_it_cannot_rotate_once() {
    the_rotation_schedule_names_once(&Transit::stand_in(), 4242);
}

/// The live case's realm is not the stand-in's: the two run side by side,
/// and each counts the lines naming its own realm in the one sink.
#[test]
fn the_rotation_schedule_names_a_realm_it_cannot_rotate_once_on_a_live_openbao() {
    if let Some(t) = Transit::live("rotation", &["acme-key"]) {
        the_rotation_schedule_names_once(&t, 4243);
    }
}

fn the_rotation_schedule_names_once(t: &Transit, realm: u32) {
    t.create_key("acme-key");
    let d = Dir::new("rotation-once");
    let open = |sec: &SecurityConfig| {
        engram_server::bao::connect(sec).expect("OpenBao");
        engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the ring")
    };
    {
        let ring = open(&t.with_tenant_keys(&d, &t.tenant("acme", "acme-key", realm)));
        let acme = ring.custodian_by_name("bao:acme").expect("the customer's key is registered");
        ring.bind_realm(Realm(realm), acme);
        ring.provision(Realm(realm), 1).expect("the realm's key, wrapped by its tenant's");
    }
    let ring = open(&t.with_tenant_keys(&d, ""));
    let _ = logged();
    let ctl = engram_server::control::Control::new();
    // Every key a millisecond old is due, checked every ten.
    engram_server::at_rest::spawn_rotation_on(&ctl, Arc::clone(&ring), None, 1, 0, Duration::from_millis(10), None);
    std::thread::sleep(Duration::from_millis(600));
    ctl.stop();
    // But for its first key, which is said as it is made; a second would be a rotation's.
    let first = format!("(realm {realm} epoch 1)");
    let named = logged_where(|l| l.contains(&format!("realm {realm}")) && !l.contains(&first));
    assert_eq!(named.len(), 1, "the schedule did not name realm {realm} once, at its first check: {named:?}");
    assert!(named[0].contains("acme"), "the line does not name the key that holds the realm: {}", named[0]);
    assert_eq!(ring.custodian_name(Realm(realm)), "keystore", "the control: the realm is bound to nothing");
    assert!(
        !named[0].contains("rotated the key"),
        "realm {realm} was rotated onto the server's own key: {}",
        named[0]
    );
}

/// The boot says what is offline as narrowly as it is (the M26 review's
/// follow-up): a namespace whose own key OpenBao refuses is named offline
/// alone, and the rest of its realm is served. The boot said the whole realm
/// was offline, its statements refused, for a refusal of one namespace's key.
#[test]
fn a_namespace_whose_own_key_is_refused_at_boot_is_named_offline_alone() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let d = Dir::new("namespace-offline");
    let sec = || {
        SecurityConfig::parse(&format!(
            "[auth]\nadmin_step_up = false\n{}\n{}\n{}\n[keys]\nkeystore = {}\ncustodian = \"bao\"\n",
            accounts(&d),
            bao_section(&bao, &d),
            pki().tls_section(),
            lit(&d.p("conf/keys")),
        ))
        .expect("parses")
    };
    {
        let sec = sec();
        engram_server::bao::connect(&sec).expect("OpenBao");
        let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the ring");
        ring.provision(Realm(7), 1).expect("realm 7's key");
        ring.namespace_key(Realm(7), Namespace(1), 1).expect("namespace 1's own key");
        ring.namespace_key(Realm(7), Namespace(2), 1).expect("namespace 2's own key");
    }
    assert!(bao.has_key("engram-realm-7-ns-2"), "the fixture: namespace 2's key has a Transit key of its own");
    bao.deny_key("engram-realm-7-ns-2", true);
    let _ = logged();
    let addr = serve(sec());
    // Served once the boot is over: what it said of its keys is said by now.
    let mut alice = session(addr, "alice");
    ok(&mut alice, "RETURN 1");
    let offline = logged_where(|l| l.contains("is OFFLINE") && l.contains("realm 7"));
    assert!(
        offline.iter().any(|l| l.contains("namespace 2 of realm 7 is OFFLINE")),
        "the boot did not name namespace 2 of realm 7 offline: {offline:?}"
    );
    assert!(
        !offline.iter().any(|l| l.contains("] realm 7 is OFFLINE")),
        "the boot named all of realm 7 offline for its one namespace's refused key: {offline:?}"
    );
}

/// Every namespace of a realm whose own key OpenBao refuses at boot is named
/// offline, in one line (the M26 review's follow-up, reviewed): the boot
/// stopped at the first refused namespace of a realm, so a second was never
/// named, and the line said the realm's other namespaces — that one among
/// them — were served.
#[test]
fn two_namespaces_whose_own_keys_are_refused_at_boot_are_both_named_offline() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let d = Dir::new("namespaces-offline");
    let sec = || {
        SecurityConfig::parse(&format!(
            "[auth]\nadmin_step_up = false\n{}\n{}\n{}\n[keys]\nkeystore = {}\ncustodian = \"bao\"\n",
            accounts(&d),
            bao_section(&bao, &d),
            pki().tls_section(),
            lit(&d.p("conf/keys")),
        ))
        .expect("parses")
    };
    {
        let sec = sec();
        engram_server::bao::connect(&sec).expect("OpenBao");
        let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the ring");
        ring.provision(Realm(71), 1).expect("realm 71's key");
        for ns in 1..=3 {
            ring.namespace_key(Realm(71), Namespace(ns), 1).expect("a namespace's own key");
        }
    }
    for ns in [2, 3] {
        let key = format!("engram-realm-71-ns-{ns}");
        assert!(bao.has_key(&key), "the fixture: namespace {ns}'s key has a Transit key of its own");
        bao.deny_key(&key, true);
    }
    let _ = logged();
    let addr = serve(sec());
    let mut alice = session(addr, "alice");
    ok(&mut alice, "RETURN 1");
    let offline = logged_where(|l| l.contains("OFFLINE") && l.contains("realm 71"));
    assert!(
        offline.iter().any(|l| l.contains("namespaces 2 and 3 of realm 71 are OFFLINE")),
        "the boot did not name both namespaces 2 and 3 of realm 71 offline: {offline:?}"
    );
    assert!(
        !offline.iter().any(|l| l.contains("] realm 71 is OFFLINE") || l.contains("namespace 2 of realm 71 is OFFLINE")),
        "the boot named realm 71, or namespace 2 alone, offline: {offline:?}"
    );
}

/// An AppRole `secret_id` is read from its reference again at every login
/// (the book's follow-up): a verifier that issues single-use secret ids keeps
/// a fresh one where the reference names it, and the server read it once, at
/// boot, and logged in with that one again whenever its token could not be
/// renewed — refused at its first login after the first, and left without
/// OpenBao.
#[test]
fn an_approle_secret_id_is_read_again_at_every_login() {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.add_approle("engram-role", "first-secret");
    let d = Dir::new("approle");
    let secret_id = d.secret("secret-id", "first-secret");
    let sec = SecurityConfig::parse(&format!(
        "[bao]\naddress = \"{}\"\n[bao.auth]\nmethod = \"approle\"\nrole_id = \"engram-role\"\nsecret_id = {secret_id}\n",
        bao.address()
    ))
    .expect("parses");
    let client = engram_server::bao::client(sec.bao.as_ref().expect("a [bao] connection")).expect("the first login");
    // The verifier hands out the next secret id, the first one spent, and
    // the token runs out.
    bao.add_approle("engram-role", "second-secret");
    std::fs::write(d.p("secrets/secret-id"), "second-secret").expect("the next secret id");
    bao.expire_tokens();
    let logins = || bao.log().iter().filter(|l| *l == "POST auth/approle/login").count();
    let before = logins();
    client
        .request("GET", "auth/token/lookup-self", None)
        .unwrap_or_else(|e| panic!("the next login did not read the secret id its reference holds now: {e}"));
    assert_eq!(logins(), before + 1, "logged in once more, with the new secret id");
}

/// What refused alice, of realm 7, a write: her LOGON, which opens her
/// realm's graph, or the statement. Its code and message.
fn refused_in_realm_7(addr: SocketAddr) -> (String, String) {
    let mut sock = connect(addr);
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70);
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s("alice")), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    let (tag, f) = read_one(&mut sock);
    if tag != 0x70 {
        return (code_of(&f), field_of(&f, "message"));
    }
    run_told(&mut sock, "CREATE (:Acme {v: 'seven'})").expect_err("a realm whose keys nothing can unwrap took a write")
}

/// [`a_realm_whose_customer_key_is_no_longer_declared_is_reported_at_boot`],
/// through the shipped binary: the boot names the realm and the key in its
/// log and on the configuration's audit record, and serves every other
/// tenant, while the realm itself is not served and its key, older than the
/// rotation period, is not rotated onto the server's own.
#[test]
fn a_customer_key_removed_from_the_config_is_reported_by_name_at_boot() {
    a_removed_customer_key_is_reported(&Transit::stand_in());
}

#[test]
fn a_customer_key_removed_from_the_config_is_reported_by_name_at_boot_on_a_live_openbao() {
    if let Some(t) = Transit::live("removed", &["acme-key"]) {
        a_removed_customer_key_is_reported(&t);
    }
}

fn a_removed_customer_key_is_reported(t: &Transit) {
    t.create_key("acme-key");
    let d = Dir::new("removed-key");
    std::fs::create_dir_all(d.p("audit")).expect("dir");
    let config = d.p("conf/engram.toml");
    let write_config = |tenant: &str| {
        let text = format!(
            "[auth]\nadmin_step_up = false\n{}\n{}\n{}\n{}{tenant}\n\
             [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
             [[namespace]]\nrealm = 7\nnamespace = 1\n",
            accounts(&d),
            t.section(&d),
            pki().tls_section(),
            t.server_keys(&d.p("conf/keys")),
            lit(&d.p("audit")),
            lit(&d.p("conf/beacons")),
            lit(&d.p("conf/audit.jsonl")),
        );
        std::fs::write(&config, &text).expect("config");
        let sec = SecurityConfig::parse(&text).expect("parses");
        engram_server::bao::connect(&sec).expect("OpenBao");
        sec
    };
    // Realm 7 under its tenant's key, as BIND REALM 7 KEYS TO 'acme' puts it.
    {
        let sec = write_config(&t.tenant("acme", "acme-key", 7));
        let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the ring");
        let acme = ring.custodian_by_name("bao:acme").expect("the customer's key is registered");
        ring.bind_realm(Realm(7), acme);
        ring.provision(Realm(7), 1).expect("realm 7's key, wrapped by its tenant's");
    }
    // The declaration removed: the server boots. It names the realm among its
    // weakened defaults once its key ring has resolved every realm's
    // custodian, after the lines before it: waited for, not read off a pause
    // in its output, which a loaded host can make longer than the pause.
    write_config("");
    let mut p = Proc::start(&config, &d.p("data"));
    let addr = p.addr();
    let said = p
        .line_where(|l| l.contains("realm 7") && l.contains("\"acme\"") && l.contains("no longer declares"))
        .unwrap_or_else(|| panic!("the boot did not name the realm and its undeclared key: {:?}", p.said));
    assert!(said.contains("[[keys.tenant]]"), "the line names what to declare again: {said}");
    let export = wait_for_export(&d, "no longer declares");
    let record = export
        .lines()
        .find(|l| l.contains("no longer declares"))
        .expect("the configuration's record");
    assert!(
        record.contains("\"weakened\"") && record.contains("realm 7") && record.contains("acme"),
        "the configuration's audit record names the realm and the key: {record}"
    );
    // Every other tenant is served. The realm is not: its graph is not
    // served without its keys, so its principal's LOGON is refused, and a
    // statement that got that far would be refused as unavailable.
    let mut bob = session(addr, "bob");
    ok(&mut bob, "CREATE (:Globex {v: 'eight'})");
    let (code, told) = refused_in_realm_7(addr);
    assert!(
        code == "Neo.ClientError.Database.DatabaseNotFound" || code == UNAVAILABLE,
        "realm 7 was refused for another reason: {code}: {told}"
    );
    // Its key is older than the rotation period: the schedule finds it due at
    // once, and leaves it out, by name, rather than move the realm to the
    // server's key.
    p.line_with("realm 7 is left out of its key's scheduled rotation");
    p.settle();
    assert!(
        !p.said.iter().any(|l| l.contains("rotated the key of realm 7")),
        "realm 7 was rotated onto the server's own key: {:?}",
        p.said
    );
    p.kill();
}

#[test]
fn a_local_accounts_verifier_is_read_from_openbao_kv() {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.put_kv("engram/alice", &[("phc", &phc())]);
    let d = Dir::new("kv");
    let sec = SecurityConfig::parse(&format!(
        "[auth]\n[[auth.role]]\nname = \"r7\"\n[[auth.grant]]\nrole = \"r7\"\naction = \"read\"\nresource = \"realm:7\"\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = \"bao:secret/data/engram/alice#phc\"\nrealms = [7]\nroles = [\"r7\"]\n\
         {}\n{}\n[keys]\nkeystore = {}\nunlock_file = {}\n",
        bao_section(&bao, &d),
        pki().tls_section(),
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
    ))
    .expect("parses");
    let addr = serve(sec);
    let mut alice = session(addr, "alice");
    ok(&mut alice, "RETURN 1");
    assert!(bao.log().iter().any(|l| l == "GET secret/data/engram/alice"));
}

/// Where the shipped binary is.
fn server_bin() -> &'static str {
    env!("CARGO_BIN_EXE_engram-server")
}

struct Proc {
    child: std::process::Child,
    lines: std::sync::mpsc::Receiver<String>,
    said: Vec<String>,
}

impl Proc {
    fn start(config: &Path, data: &Path) -> Proc {
        let _ = std::fs::remove_file(data.join(engram_store::dirlock::LOCK_FILE));
        let mut child = std::process::Command::new(server_bin())
            .arg("127.0.0.1:0")
            .arg("--data-dir")
            .arg(data)
            .arg("--config")
            .arg(config)
            .stderr(std::process::Stdio::piped())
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
        let deadline = Instant::now() + Duration::from_secs(60);
        while let Ok(l) = self.lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            self.said.push(l.clone());
            if l.contains(needle) {
                return Some(l);
            }
        }
        None
    }
    /// The first line `holds` is true of, whether already read or still to
    /// come within a minute.
    fn line_where(&mut self, holds: impl Fn(&str) -> bool) -> Option<String> {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(l) = self.said.iter().find(|l| holds(l)) {
                return Some(l.clone());
            }
            let l = self.lines.recv_timeout(deadline.saturating_duration_since(Instant::now())).ok()?;
            self.said.push(l);
        }
    }
    /// The line carrying `needle`, whether already read or still to come.
    fn line_with(&mut self, needle: &str) -> String {
        if let Some(l) = self.said.iter().find(|l| l.contains(needle)) {
            return l.clone();
        }
        self.wait_for(needle)
            .unwrap_or_else(|| panic!("no log line carries {needle}: {:?}", self.said))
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
    /// A failing test never leaves a server running — one that did would hold
    /// the test's output open and hang whatever reads it.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn a_server_whose_every_key_openbao_wraps_serves_across_a_restart_and_refuses_to_start_without_it() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let d = Dir::new("root");
    let config = d.p("conf/engram.toml");
    std::fs::write(
        &config,
        format!(
            "[auth]\n{}\n{}\n{}\n[keys]\nkeystore = {}\ncustodian = \"bao\"\n\n[[namespace]]\nrealm = 7\nnamespace = 1\n",
            accounts(&d),
            bao_section(&bao, &d),
            pki().tls_section(),
            lit(&d.p("conf/keys")),
        ),
    )
    .expect("config");
    let mut p = Proc::start(&config, &d.p("data"));
    let addr = p.addr();
    let mut alice = session(addr, "alice");
    ok(&mut alice, "CREATE (:Kept {v: 'across the restart'})");
    p.kill();
    assert!(!d.p("conf/keys").exists(), "no keystore file: the root key is OpenBao's");
    assert!(d.p("conf/keys.table").exists(), "only the table of wrapped keys");
    assert!(bao.has_key("engram-realm-7"), "realm 7's key is wrapped by its own Transit key");

    let mut p = Proc::start(&config, &d.p("data"));
    let addr = p.addr();
    let mut alice = session(addr, "alice");
    assert_eq!(ok(&mut alice, "MATCH (n:Kept) RETURN n.v"), vec![vec![s("across the restart")]]);
    p.kill();

    // OpenBao unreachable: the server does not start without its keys.
    bao.set_down(true);
    let mut p = Proc::start(&config, &d.p("data"));
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(st) = p.child.try_wait().expect("wait") {
            break st;
        }
        assert!(Instant::now() < deadline, "the server kept running without its custodian");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(!status.success(), "started without its custodian");
    let _ = p.wait_for("never-said");
    assert!(
        p.said.iter().any(|l| l.contains("OpenBao")),
        "and says why: {:?}",
        p.said
    );
}

/// With every key in OpenBao no keystore file is opened first, so the
/// directory the key table goes in is made by the ring itself — and is
/// readable by its owner only, as every directory the server makes for keys
/// is, whatever the directory around it lets in: mode 0700 on Unix, and on
/// Windows the owner-only list, which takes nothing from its parent.
#[test]
fn the_key_tables_directory_a_server_makes_for_openbao_is_owner_only() {
    the_key_tables_directory_is_owner_only(&Transit::stand_in());
}

#[test]
fn the_key_tables_directory_a_server_makes_for_openbao_is_owner_only_on_a_live_openbao() {
    if let Some(t) = Transit::live("tabledir", &[]) {
        the_key_tables_directory_is_owner_only(&t);
    }
}

fn the_key_tables_directory_is_owner_only(t: &Transit) {
    let d = Dir::new("table-dir");
    let held = d.p("conf/held");
    #[cfg(windows)]
    {
        let out = std::process::Command::new("icacls")
            .arg(d.p("conf"))
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)(R)"])
            .output()
            .expect("run icacls");
        assert!(out.status.success(), "icacls: {}", String::from_utf8_lossy(&out.stdout));
    }
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nadmin_step_up = false\n{}\n{}\n{}",
        accounts(&d),
        t.section(&d),
        t.server_keys(&held.join("keys")),
    ))
    .expect("parses");
    engram_server::bao::connect(&sec).expect("OpenBao");
    drop(engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the ring"));
    assert!(held.join("keys.table").exists(), "the key table, in the directory the ring made");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&held).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "the key table's directory");
    }
    #[cfg(windows)]
    {
        // As PowerShell's Get-Acl reads it, in SDDL: PROTECTED ("P"), and an
        // entry for no one but the owner, SYSTEM and Administrators.
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", "(Get-Acl -LiteralPath $env:ENGRAM_ACL_OF).Sddl"])
            .env("ENGRAM_ACL_OF", &held)
            .env_remove("PSModulePath")
            .output()
            .expect("run powershell");
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        assert!(out.status.success() && s.starts_with("O:"), "Get-Acl: {s}");
        let owner = s[2..].split(['G', 'D']).next().unwrap_or_default();
        let dacl = s.split("D:").nth(1).unwrap_or_default().split("S:").next().unwrap_or_default();
        let (flags, entries) = dacl.split_at(dacl.find('(').unwrap_or(dacl.len()));
        assert!(flags.contains('P'), "the key table's directory takes its parent's list: {s}");
        for entry in entries.trim_start_matches('(').trim_end_matches(')').split(")(") {
            let fields: Vec<&str> = entry.split(';').collect();
            let (kind, trustee) = (fields[0], fields.get(5).copied().unwrap_or_default());
            assert!(
                kind == "D" || (kind == "A" && [owner, "SY", "BA"].contains(&trustee)),
                "the key table's directory lets {trustee} in ({entry}): {s}"
            );
        }
    }
}

/// What the custodian answered is the operator's, never the client's. A
/// realm whose Transit key OpenBao refuses is refused to its client as "keys
/// unavailable" and a reference, and nothing else: not OpenBao's method, path,
/// status or errors, which name the custodian's layout and its key. The
/// server's log carries that answer on the line with the same reference, so
/// the operator the client quotes it to can find the cause. An outage is one
/// line and one audit record, however many statements it refuses: a tenant
/// retrying at wire speed does not write the operator's log for it.
///
/// An administrative statement that needs one of the realm's keys is refused
/// the same way (remediation plan M36): a key administrator's new column key
/// and rotation are told "keys unavailable" and a reference, the custodian's
/// answer on the operator's line with it and the refusal on the audit trail.
/// Each starts as every statement of the realm does, with the realm's keys
/// asked for again, so each meets the same refusal — the same outage, told
/// the same reference, on the same line and the same record.
/// A column key met inside a statement, and a key the ring evicted, are
/// refused so by `a_custodian_refusal_inside_a_statement_names_no_custodian_path`
/// below and by engram-bolt's `an_unavailable_custodian_fails_the_statement_not_the_process`.
#[test]
fn a_keys_unavailable_refusal_names_no_custodian_path() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let d = Dir::new("ref");
    let config = root_config(&bao, &d, 1);
    let mut p = Proc::start(&config, &d.p("data"));
    let addr = p.addr();
    let mut alice = session(addr, "alice");
    ok(&mut alice, "CREATE (:Kept {v: 'behind the custodian'})");

    // OpenBao refuses realm 7's key: within the verification interval, the
    // realm's statements are refused.
    bao.deny_key("engram-realm-7", true);
    let deadline = Instant::now() + Duration::from_secs(15);
    let told = loop {
        match run_told(&mut alice, "MATCH (n:Kept) RETURN n.v") {
            Ok(_) => {
                assert!(Instant::now() < deadline, "the refused key kept serving");
                std::thread::sleep(Duration::from_millis(250));
            }
            Err((code, message)) => {
                assert_eq!(code, UNAVAILABLE, "{message}");
                break message;
            }
        }
    };
    let reference = reference_in(&told);
    let line = p.line_with(&reference);
    assert!(
        line.contains("transit/decrypt/engram-realm-7") && line.contains("403") && line.contains("permission denied"),
        "the operator's line carries the custodian's answer: {line}"
    );

    // The same outage, refused again and again: the same reference, and no
    // new line.
    for _ in 0..5 {
        let (code, again) = run_told(&mut alice, "MATCH (n:Kept) RETURN n.v").expect_err("still refused");
        assert_eq!(code, UNAVAILABLE, "{again}");
        assert_eq!(reference_in(&again), reference, "one outage, one reference");
    }
    p.settle();
    let lines = p.said.iter().filter(|l| l.contains("keys are unavailable")).count();
    assert_eq!(lines, 1, "one outage, one line: {:?}", p.said);

    // On the audit trail too — once.
    let export = wait_for_export(&d, "\"op\":\"unavailable\"");
    let records: Vec<&str> = export.lines().filter(|l| l.contains("\"op\":\"unavailable\"")).collect();
    assert_eq!(records.len(), 1, "one outage, one record: {export}");
    assert!(records[0].contains("\"key_realm\":7"), "the record names the realm: {}", records[0]);

    // A key administrator's statements that need one of the realm's keys: a
    // new column key, wrapped by the realm's Transit key, and a rotation.
    // Each is refused as it starts, the realm's keys asked for again there:
    // the same outage, and the same reference.
    let mut kate = session(addr, "kate");
    let mut references = std::collections::BTreeSet::from([reference.clone()]);
    for statement in ["CREATE COLUMN KEY k ON GRAPH 7/1", "ROTATE KEYS FOR REALM 7"] {
        let (code, told) = run_told(&mut kate, statement).expect_err(statement);
        assert_eq!(code, UNAVAILABLE, "{statement}: {told}");
        let admin = reference_in(&told);
        let line = p.line_with(&admin);
        assert!(
            line.contains("engram-realm-7") && line.contains("403") && line.contains("permission denied"),
            "{statement}: the operator's line carries the custodian's answer: {line}"
        );
        references.insert(admin);
    }
    // Each reference given out on the record once.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let export = wait_for_export(&d, "\"op\":\"unavailable\"");
        let records = export.lines().filter(|l| l.contains("\"op\":\"unavailable\"")).count();
        if records == references.len() {
            break;
        }
        assert!(
            records < references.len() && Instant::now() < deadline,
            "{} references, {records} records: {export}",
            references.len()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The statement boundary is not the only place a key is asked for. A
/// realm's first write wraps its first key, and a tenant administrator's new
/// column key is wrapped as it is made. Each is asked for at the start of the
/// statement that needs it, where its keys are resolved, and never inside it
/// (remediation plan M26). A custodian that refuses at either point is
/// refused to the client just as at the boundary: "keys unavailable" and a
/// reference, the custodian's answer on the operator's line with that
/// reference, and the refusal on the audit trail. A key the server makes is
/// held from its making — a rotation's new generation, a column key or its
/// new generation — so the first statement, or the first COMMIT, that seals
/// under it asks OpenBao nothing.
#[test]
fn a_custodian_refusal_inside_a_statement_names_no_custodian_path() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let d = Dir::new("mid");
    // Asked about again only hourly: the statement boundary has a fresh
    // answer throughout, so each refusal below is met inside the statement.
    let config = root_config(&bao, &d, 3600);
    let mut p = Proc::start(&config, &d.p("data"));
    let addr = p.addr();
    let mut alice = session(addr, "alice");
    let mut kate = session(addr, "kate");
    let mut tad = session(addr, "tad");
    fn refused(p: &mut Proc, told: Result<(), (String, String)>, what: &str, on_the_line: &[&str]) -> String {
        let (code, message) = told.expect_err(what);
        assert_eq!(code, UNAVAILABLE, "{what}: {message}");
        let reference = reference_in(&message);
        let line = p.line_with(&reference);
        for said in on_the_line.iter().chain(&["403", "permission denied"]) {
            assert!(line.contains(said), "{what}: the operator's line carries {said:?}: {line}");
        }
        reference
    }
    let mut references = std::collections::BTreeSet::new();

    // The realm's first write: its first key is wrapped, under a Transit key
    // made for it then, and OpenBao refuses.
    bao.deny_key("engram-realm-7", true);
    let told = run_told(&mut alice, "CREATE (:Kept {v: 'first'})").map(|_| ());
    references.insert(refused(&mut p, told, "the first write", &["transit/keys/engram-realm-7"]));

    // The first write after a rotation asks OpenBao nothing: the new
    // generation is held from its making, which wrapped it.
    bao.deny_key("engram-realm-7", false);
    ok(&mut alice, "CREATE (:Kept {v: 'second'})");
    ok(&mut kate, "ROTATE KEYS FOR REALM 7");
    bao.deny_key("engram-realm-7", true);
    ok(&mut alice, "CREATE (:Kept {v: 'third'})");

    // A new column key's first use, the ENCRYPT that backfills its property,
    // asks OpenBao nothing. The key is made under the graph's administration
    // view, which holds remote unwraps, so the server holds it from its
    // making (remediation plan M26), as an unwrap would hold it: the ENCRYPT
    // runs while OpenBao refuses. A column key of a namespace's graph is
    // wrapped by the namespace's own Transit key (L-864), not the realm's,
    // so both are refused: with the realm's alone, a key not held would be
    // unwrapped at the ENCRYPT's start and the step would prove nothing
    // (L-1409).
    bao.deny_key("engram-realm-7", false);
    ok(&mut alice, "CREATE (:Kept {v: 'fourth'})");
    ok(&mut kate, "CREATE COLUMN KEY k ON GRAPH 7/1");
    bao.deny_key("engram-realm-7", true);
    bao.deny_key("engram-realm-7-ns-1", true);
    ok(&mut kate, "ALTER PROPERTY ssn ON GRAPH 7/1 ENCRYPT WITH KEY k");

    // Nor does a column key's new generation, first used by a session's
    // statement: a rotation makes it under the administration view too, so
    // the write of the property, which seals under it, finds it held.
    bao.deny_key("engram-realm-7", false);
    bao.deny_key("engram-realm-7-ns-1", false);
    ok(&mut kate, "ROTATE COLUMN KEY k ON GRAPH 7/1");
    bao.deny_key("engram-realm-7", true);
    bao.deny_key("engram-realm-7-ns-1", true);
    ok(&mut alice, "CREATE (:Person {ssn: '123-45-6789'})");

    // COMMIT: an explicit transaction seals its writes as it commits, under
    // the keys resolved at the commit's start. The realm rotates between the
    // transaction's statement and its COMMIT, and the new generation, held
    // from its making, seals the COMMIT with OpenBao refusing.
    bao.deny_key("engram-realm-7", false);
    bao.deny_key("engram-realm-7-ns-1", false);
    ok(&mut alice, "CREATE (:Kept {v: 'fifth'})");
    let told = commit_told(&mut alice, "CREATE (:Kept {v: 'sixth'})", || {
        ok(&mut kate, "ROTATE KEYS FOR REALM 7");
        bao.deny_key("engram-realm-7", true);
    });
    told.unwrap_or_else(|(code, message)| panic!("a COMMIT under a generation held from its making: {code}: {message}"));

    // A tenant's own administrator, making a column key for its realm
    // (remediation plan M36): its statement starts with the realm's keys
    // resolved, and the new key is wrapped inside it — under the graph's
    // namespace's Transit key (L-864) — which OpenBao refuses.
    bao.deny_key("engram-realm-7-ns-1", true);
    let told = run_told(&mut tad, "CREATE COLUMN KEY k2 ON GRAPH 7/1").map(|_| ());
    references.insert(refused(&mut p, told, "a tenant administrator's CREATE COLUMN KEY", &["engram-realm-7-ns-1"]));

    // Each reference given out is one outage's, and on the audit trail once.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let export = wait_for_export(&d, "\"op\":\"unavailable\"");
        let records = export.lines().filter(|l| l.contains("\"op\":\"unavailable\"")).count();
        if records == references.len() {
            break;
        }
        assert!(
            records < references.len() && Instant::now() < deadline,
            "{} references, {records} records: {export}",
            references.len()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A point-in-time transaction (`BEGIN {engram.asOf}`) whose realm's key
/// OpenBao refuses after it began — across an `ENCRYPT` that moved the column
/// catalogue under it, so its view is taken again under the new one — is
/// refused as any statement is: "keys unavailable" and a reference, and
/// nothing of OpenBao's answer, which is on the operator's line under that
/// reference. Taking the view again reads no key, so the refusal is the
/// statement's own, met as it starts or as it reads: this pins the whole
/// path, not the view's refusal alone.
#[test]
fn an_as_of_transaction_across_an_unavailable_key_names_no_custodian_path() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let d = Dir::new("asof");
    let config = root_config(&bao, &d, 1);
    let mut p = Proc::start(&config, &d.p("data"));
    let addr = p.addr();
    let mut alice = session(addr, "alice");
    let mut kate = session(addr, "kate");
    // A write, and the bookmark its commit is told.
    let mut b = msg(0x10, vec![Pack::Value(s("CREATE (:Kept {v: 'behind the custodian'})")), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    alice.write_all(&b).expect("run");
    assert_eq!(read_one(&mut alice).0, 0x70, "RUN");
    let (tag, f) = read_one(&mut alice);
    assert_eq!(tag, 0x70, "PULL: {f:?}");
    let bookmark = field_of(&f, "bookmark");
    assert!(!bookmark.is_empty(), "the write was told a bookmark: {f:?}");

    alice.write_all(&msg(0x11, vec![map(&[("engram.asOf", s(&bookmark))])])).expect("begin");
    let (tag, f) = read_one(&mut alice);
    assert_eq!(tag, 0x70, "BEGIN at the bookmark: {f:?}");
    assert_eq!(ok(&mut alice, "MATCH (n:Kept) RETURN n.v"), vec![vec![s("behind the custodian")]], "the control");

    // The catalogue moves under the transaction, and then OpenBao refuses
    // the realm's key.
    ok(&mut kate, "CREATE COLUMN KEY k ON GRAPH 7/1");
    ok(&mut kate, "ALTER PROPERTY ssn ON GRAPH 7/1 ENCRYPT WITH KEY k");
    bao.deny_key("engram-realm-7", true);
    let deadline = Instant::now() + Duration::from_secs(15);
    let told = loop {
        match run_told(&mut alice, "MATCH (n:Kept) RETURN n.v") {
            Ok(_) => {
                assert!(Instant::now() < deadline, "the refused key kept serving the transaction");
                std::thread::sleep(Duration::from_millis(250));
            }
            Err((code, message)) => {
                assert_eq!(code, UNAVAILABLE, "{message}");
                break message;
            }
        }
    };
    let reference = reference_in(&told);
    let line = p.line_with(&reference);
    assert!(
        line.contains("engram-realm-7") && line.contains("403") && line.contains("permission denied"),
        "the operator's line carries the custodian's answer: {line}"
    );
}

/// `DROP NAMESPACE` reaches a key table backed up before it (remediation plan
/// NEW-3): under OpenBao each namespace's own key is wrapped by a Transit key
/// of its own, and the drop deletes it. So the table's file, copied before the
/// drop as a backup job copies it, opens nothing sealed under the namespace's
/// key afterwards — while the realm's own keys, wrapped by the realm's Transit
/// key, still unwrap from the same copy: the realm was not shredded. A column
/// key of the namespace's graph, made over the wire, goes with the drop too:
/// it is wrapped under the namespace's Transit key (remediation plan L-864).
#[test]
fn a_key_table_backup_from_before_a_namespace_drop_opens_nothing_under_openbao() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let d = Dir::new("nsdrop");
    // The server serves TLS, and the key administrators drop the namespace
    // over it.
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nadmin_step_up = false\n{}\n{}\n{}\n[keys]\nkeystore = {}\ncustodian = \"bao\"\n\n[[namespace]]\nrealm = 7\nnamespace = 1\n",
        accounts(&d),
        bao_section(&bao, &d),
        pki().tls_section(),
        lit(&d.p("conf/keys")),
    ))
    .expect("parses");
    let (custodian, _) = engram_server::bao::custodians(sec.keys.as_ref().expect("keys")).expect("the custodians");
    let custodian = custodian.expect("OpenBao wraps every key");
    let addr = serve(sec);
    let mut alice = session(addr, "alice");
    ok(&mut alice, "CREATE (:Kept {v: 'in namespace 1'})");
    let mut tad = session(addr, "tad");
    ok(&mut tad, "CREATE COLUMN KEY hr ON GRAPH 7/1");
    let backup = d.p("conf/backup.table");
    std::fs::copy(d.p("conf/keys.table"), &backup).expect("the backup of the key table");

    let mut kate = session(addr, "kate");
    let rows = ok(&mut kate, "DROP NAMESPACE 1 FOR REALM 7");
    let Value::Str(id) = rows[0][0].clone() else {
        panic!("a request id: {rows:?}");
    };
    let mut omar = session(addr, "omar");
    ok(&mut omar, &format!("APPROVE REQUEST '{id}'"));

    // The copy, opened by whoever holds it: its rows, and this OpenBao.
    let table = engram_keystore::FileKeyTable::open_read_only(&backup).expect("the backup's table");
    let ring = engram_crypto::KeyRing::new(
        custodian,
        Arc::new(table),
        Arc::new(engram_crypto::SystemKeyRng::new()),
        engram_crypto::KeyRingConfig::default(),
    );
    let epoch = ring.current_epoch(Realm(7)).expect("the backup holds realm 7's generation");
    let own = engram_crypto::KeyId::namespace(Realm(7), Namespace(1));
    let unwrapped = ring.key(own).map(|_| ());
    assert!(
        matches!(unwrapped, Err(engram_crypto::KeyError::Unavailable { .. })),
        "a key-table backup from before the drop unwrapped namespace 1's key: {unwrapped:?}"
    );
    assert!(
        ring.key(engram_crypto::KeyId::in_namespace(Realm(7), Namespace(1), epoch)).is_err(),
        "the backup derived the key namespace 1's values were sealed under"
    );
    let hr = engram_crypto::KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(engram_crypto::COLUMN_EPOCHS.start));
    let unwrapped = ring.key(hr).map(|_| ());
    assert!(
        matches!(unwrapped, Err(engram_crypto::KeyError::Unavailable { .. })),
        "a key-table backup from before the drop unwrapped the dropped graph's column key: {unwrapped:?}"
    );
    assert!(
        ring.key(engram_crypto::KeyId::new(Realm(7), epoch)).is_ok(),
        "the control: the realm's own key unwraps from the same backup"
    );
    assert!(!bao.has_key("engram-realm-7-ns-1"), "the drop deleted the namespace's Transit key");
    assert!(bao.has_key("engram-realm-7"), "and not its realm's");
}

/// A client configuration that trusts OpenBao PKI's authority alone, built
/// as the harness builds its own: the ring provider, and resumption off, so
/// each connection is a full handshake verified against the certificate
/// served at that moment.
fn pki_client(bao: &MockBao) -> Arc<rustls::ClientConfig> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(bao.ca_pem().as_bytes()) {
        roots.add(c.expect("pem")).expect("root");
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.resumption = rustls::client::Resumption::disabled();
    Arc::new(cfg)
}

/// The leaf certificate the server at `addr` serves: from a session verified
/// against `client`'s authority for `localhost`, which logs on and runs a
/// statement.
fn leaf_served(addr: SocketAddr, client: &Arc<rustls::ClientConfig>) -> Vec<u8> {
    let tls = connect_by(|| engram_test_tls::stream_with((addr, "localhost"), Arc::clone(client)));
    let chain = tls.negotiated().server_chain;
    let (tag, mut tls) = session_on(tls, "anyone");
    assert_eq!(tag, 0x70, "a TLS session verified against the PKI's authority");
    ok(&mut tls, "RETURN 1");
    chain.first().expect("a certificate").to_vec()
}

#[test]
fn a_tls_certificate_from_openbao_pki_serves_and_is_renewed_before_it_expires() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let d = Dir::new("pki");
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nmode = \"off\"\n{}\n[tls]\n[tls.bao_pki]\nrole = \"engram\"\ncommon_name = \"localhost\"\n\
         alt_names = [\"localhost\", \"127.0.0.1\"]\nttl = \"6s\"\n",
        bao_section(&bao, &d),
    ))
    .expect("parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    let client = pki_client(&bao);
    let leaf = || leaf_served(addr, &client);
    let first = leaf();
    assert!(bao.log().iter().any(|l| l == "POST pki/sign/engram"));
    assert_eq!(bao.private_keys_returned(), 0, "the key never left the server");
    // At two thirds of six seconds, a new certificate.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let now = leaf();
        if now != first {
            break;
        }
        assert!(Instant::now() < deadline, "the certificate was never renewed");
    }
}

/// A renewal from OpenBao PKI is on the audit record before a handshake is
/// served under it, as a file's reload is: a `config` record, the server's
/// own, whose source is `tls renewal from OpenBao PKI` and whose digest is
/// the SHA-256 fingerprint of the certificate it serves from then on.
#[test]
fn a_certificate_renewed_from_openbao_pki_is_audited() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let d = Dir::new("pki-audited");
    std::fs::create_dir_all(d.p("audit")).expect("dir");
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nmode = \"off\"\n{}\n[keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [tls]\n[tls.bao_pki]\nrole = \"engram\"\ncommon_name = \"localhost\"\n\
         alt_names = [\"localhost\", \"127.0.0.1\"]\nttl = \"6s\"\n",
        bao_section(&bao, &d),
        lit(&d.p("conf/keys")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("conf/beacons")),
        lit(&d.p("conf/audit.jsonl")),
    ))
    .expect("parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    let client = pki_client(&bao);
    let leaf = || leaf_served(addr, &client);
    let first = leaf();
    let deadline = Instant::now() + Duration::from_secs(20);
    let renewed = loop {
        std::thread::sleep(Duration::from_millis(500));
        let now = leaf();
        if now != first {
            break now;
        }
        assert!(Instant::now() < deadline, "the certificate was never renewed");
    };
    let fingerprint: String = ring::digest::digest(&ring::digest::SHA256, &renewed)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let export = wait_for_export(&d, &format!("\"digest\":\"{fingerprint}\""));
    let record = export.lines().find(|l| l.contains(&fingerprint)).expect("the line just found");
    assert!(
        record.contains("\"event\":\"config\"")
            && record.contains("\"source\":\"tls renewal from OpenBao PKI\"")
            && record.contains("\"realm\":0"),
        "the renewal served is not on the record as the server's own: {record}"
    );
}

/// [`pki_client`], presenting `identity`: a client certificate the test
/// binary's authority issued.
fn pki_client_as(bao: &MockBao, identity: &engram_test_tls::ClientIdentity) -> Arc<rustls::ClientConfig> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(bao.ca_pem().as_bytes()) {
        roots.add(c.expect("pem")).expect("root");
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![identity.der.clone()],
            PrivateKeyDer::from_pem_slice(identity.key_pem.as_bytes()).expect("key"),
        )
        .expect("client auth");
    cfg.resumption = rustls::client::Resumption::disabled();
    Arc::new(cfg)
}

/// A revocation list from the test binary's authority naming `revoked`.
fn client_crl(revoked: &[u64]) -> String {
    rcgen::CertificateRevocationListParams {
        this_update: rcgen::date_time_ymd(2025, 1, 1),
        next_update: rcgen::date_time_ymd(2099, 1, 1),
        crl_number: rcgen::SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|s| rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from(*s),
                revocation_time: rcgen::date_time_ymd(2025, 1, 1),
                reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    }
    .signed_by(pki().issuer())
    .expect("crl")
    .pem()
    .expect("pem")
}

/// Under `[tls.bao_pki]` the server's certificate is OpenBao's, and what
/// verifies client certificates is still files: a revocation list replaced
/// is served at the next check of `reload_interval_secs`, as it is with a
/// certificate from a file. It was served only at the PKI certificate's next
/// renewal — two thirds of its life away, forty minutes for this hour-long
/// one — so a revoked client certificate kept connecting until then. The
/// certificate a handshake presents stays the one OpenBao signed.
#[test]
fn a_revocation_list_replaced_under_a_pki_certificate_is_served_at_the_next_reload_check() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let d = Dir::new("pki-crl");
    let list = d.p("conf/clients.crl.pem");
    std::fs::write(&list, client_crl(&[])).expect("the list");
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nmode = \"off\"\n{}\n[tls]\nclient_auth = \"required\"\nclient_ca = {}\ncrls = [{}]\n\
         reload_interval_secs = 1\n[tls.bao_pki]\nrole = \"engram\"\ncommon_name = \"localhost\"\n\
         alt_names = [\"localhost\", \"127.0.0.1\"]\nttl = \"3600s\"\n",
        bao_section(&bao, &d),
        lit(&pki().ca_file()),
        lit(&list),
    ))
    .expect("parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    // Verifies the server against OpenBao's authority, and presents a client
    // certificate the binary's authority issued, serial 91.
    let identity = pki().client_identity("worker", Some("spiffe://engram.test/revoked-later"), 91);
    let client = pki_client_as(&bao, &identity);
    let first = connect_by(|| engram_test_tls::stream_with((addr, "localhost"), Arc::clone(&client)));
    let pki_leaf = first.negotiated().server_chain.first().expect("a certificate").to_vec();
    let (tag, _) = session_on(first, "anyone");
    assert_eq!(tag, 0x70, "the control: the certificate the list does not yet name is served");
    // Whether a new session with the certificate is refused: its handshake,
    // or the first read after it, fails.
    let refused = || match engram_test_tls::handshake((addr, "localhost"), Arc::clone(&client)) {
        Err(_) => true,
        Ok(mut s) => {
            s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
            let mut v = [0u8; 4];
            s.write_all(&DRIVER_HANDSHAKE).is_err() || s.read_exact(&mut v).is_err()
        }
    };
    std::fs::write(&list, client_crl(&[91])).expect("the replaced list");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !refused() {
        assert!(
            Instant::now() < deadline,
            "a revocation list replaced under a certificate from OpenBao PKI was not served within 15 s"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    // A sibling the list does not name is still served, under the
    // certificate OpenBao signed.
    let other = pki().client_identity("worker", Some("spiffe://engram.test/kept"), 92);
    let sibling = pki_client_as(&bao, &other);
    let kept = connect_by(|| engram_test_tls::stream_with((addr, "localhost"), Arc::clone(&sibling)));
    assert_eq!(
        kept.negotiated().server_chain.first().map(|c| c.to_vec()),
        Some(pki_leaf),
        "the reload replaced the certificate OpenBao signed"
    );
    let (tag, _) = session_on(kept, "anyone");
    assert_eq!(tag, 0x70, "a certificate the list does not name was refused");
}

/// How many certificates OpenBao PKI has been asked to sign.
fn signatures_asked(bao: &MockBao) -> usize {
    bao.log().iter().filter(|l| *l == "POST pki/sign/engram").count()
}

/// While a renewal from OpenBao PKI is due and failing, a revocation list
/// replaced is still served at the next check of `reload_interval_secs`. A
/// failed renewal is tried again five seconds later, and every wake of the
/// one thread that renews and watches the files was such a retry, which
/// skipped the files: from the renewal's due time until OpenBao signed again
/// — up to a third of the certificate's life — a revoked client certificate
/// kept connecting. The certificate served meanwhile is still the one OpenBao
/// signed first, in date.
#[test]
fn a_revocation_list_replaced_while_a_pki_renewal_fails_is_served_at_the_next_reload_check() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let d = Dir::new("pki-crl-failing");
    let list = d.p("conf/clients.crl.pem");
    std::fs::write(&list, client_crl(&[])).expect("the list");
    // Renewed at two thirds of 36 s, then every few seconds as each attempt
    // fails; the files are checked every 5 s, as often as a failed renewal
    // is retried.
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nmode = \"off\"\n{}\n[tls]\nclient_auth = \"required\"\nclient_ca = {}\ncrls = [{}]\n\
         reload_interval_secs = 5\n[tls.bao_pki]\nrole = \"engram\"\ncommon_name = \"localhost\"\n\
         alt_names = [\"localhost\", \"127.0.0.1\"]\nttl = \"36s\"\n",
        bao_section(&bao, &d),
        lit(&pki().ca_file()),
        lit(&list),
    ))
    .expect("parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    // The certificate is signed after this, so it is valid until 36 s after
    // it at the earliest.
    let started = Instant::now();
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    let identity = pki().client_identity("worker", Some("spiffe://engram.test/revoked-while-failing"), 93);
    let client = pki_client_as(&bao, &identity);
    let first = connect_by(|| engram_test_tls::stream_with((addr, "localhost"), Arc::clone(&client)));
    let pki_leaf = first.negotiated().server_chain.first().expect("a certificate").to_vec();
    let (tag, _) = session_on(first, "anyone");
    assert_eq!(tag, 0x70, "the control: the certificate the list does not yet name is served");
    // OpenBao stops answering: every renewal from here fails.
    bao.set_down(true);
    let due = started + Duration::from_secs(34);
    while signatures_asked(&bao) < 2 {
        assert!(Instant::now() < due, "the renewal was never tried");
        std::thread::sleep(Duration::from_millis(100));
    }
    // A renewal has failed. The list is replaced, revoking the certificate.
    std::fs::write(&list, client_crl(&[93])).expect("the replaced list");
    let replaced = Instant::now();
    // Served at the next check, 5 s on, and well before the certificate
    // OpenBao signed first expires, which would refuse every handshake.
    let deadline = (replaced + Duration::from_secs(9)).min(started + Duration::from_secs(35));
    let refused = || match engram_test_tls::handshake((addr, "localhost"), Arc::clone(&client)) {
        Err(_) => true,
        Ok(mut s) => {
            s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
            let mut v = [0u8; 4];
            s.write_all(&DRIVER_HANDSHAKE).is_err() || s.read_exact(&mut v).is_err()
        }
    };
    while !refused() {
        assert!(
            Instant::now() < deadline,
            "a revocation list replaced while the PKI certificate's renewal failed was not served within {:?} \
             ({} signatures asked)",
            replaced.elapsed(),
            signatures_asked(&bao)
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    // The renewal is still failing, and a sibling the list does not name is
    // still served the certificate OpenBao signed first: what refused the
    // other is the list, not an expired certificate.
    let other = pki().client_identity("worker", Some("spiffe://engram.test/kept-while-failing"), 95);
    let sibling = pki_client_as(&bao, &other);
    let kept = connect_by(|| engram_test_tls::stream_with((addr, "localhost"), Arc::clone(&sibling)));
    assert_eq!(
        kept.negotiated().server_chain.first().map(|c| c.to_vec()),
        Some(pki_leaf),
        "the certificate served is not the one OpenBao signed first"
    );
    let (tag, _) = session_on(kept, "anyone");
    assert_eq!(tag, 0x70, "a certificate the list does not name was refused");
    assert!(signatures_asked(&bao) >= 2);
}

/// A certificate OpenBao PKI signed for a renewal whose configuration does
/// not build — here a revocation list replaced by one that does not parse —
/// is held, and served once the configuration builds again, without OpenBao
/// being asked to sign again meanwhile. Each retry asked for a new
/// certificate, every five seconds for as long as the list stayed broken,
/// and served none of them.
#[test]
fn a_certificate_signed_for_a_renewal_that_did_not_build_is_served_without_signing_again() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let d = Dir::new("pki-held");
    let list = d.p("conf/clients.crl.pem");
    std::fs::write(&list, client_crl(&[])).expect("the list");
    // Renewed at two thirds of 30 s; the certificate signed then is good for
    // 30 s more, past the end of the test.
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nmode = \"off\"\n{}\n[tls]\nclient_auth = \"optional\"\nclient_ca = {}\ncrls = [{}]\n\
         reload_interval_secs = 1\n[tls.bao_pki]\nrole = \"engram\"\ncommon_name = \"localhost\"\n\
         alt_names = [\"localhost\", \"127.0.0.1\"]\nttl = \"30s\"\n",
        bao_section(&bao, &d),
        lit(&pki().ca_file()),
        lit(&list),
    ))
    .expect("parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    let client = pki_client(&bao);
    let first = leaf_served(addr, &client);
    assert_eq!(signatures_asked(&bao), 1, "the boot's certificate");
    // The list no longer parses: no configuration builds until it is put
    // right, the renewal's included.
    std::fs::write(&list, "-----BEGIN X509 CRL-----\nnot a revocation list\n-----END X509 CRL-----\n")
        .expect("the broken list");
    let due = Instant::now() + Duration::from_secs(30);
    while signatures_asked(&bao) < 2 {
        assert!(Instant::now() < due, "the renewal was never tried");
        std::thread::sleep(Duration::from_millis(100));
    }
    // Retried for twelve seconds: the certificate already signed is built
    // again, and OpenBao is not asked for another.
    std::thread::sleep(Duration::from_secs(12));
    assert_eq!(
        signatures_asked(&bao),
        2,
        "OpenBao was asked to sign again while the certificate it signed for the renewal was not yet served"
    );
    // The list is put right: the certificate signed for the renewal is
    // served, and still no other is asked for.
    std::fs::write(&list, client_crl(&[])).expect("the list put right");
    let renewed = leaf_served(addr, &client);
    assert_ne!(renewed, first, "the certificate signed for the renewal was not served");
    assert_eq!(signatures_asked(&bao), 2, "the certificate served was signed afresh");
}

// ─── Each OpenBao key the file sets, acted on (remediation plan G7) ─────────

/// A `[bao]` section for `bao` with the static root token, and `more` among
/// its lines.
fn bao_with(bao: &MockBao, d: &Dir, more: &str) -> String {
    format!(
        "[bao]\naddress = \"{}\"\nverify_every_secs = 1\n{more}\n[bao.auth]\nmethod = \"token\"\ntoken = {}\n",
        bao.address(),
        d.secret("bao-token", "root")
    )
}

/// `[keys] transit_mount` and `transit_prefix` are where the server's own
/// Transit keys live and what they are named: a server whose every key
/// OpenBao wraps, given `kms` and `tenant-`, wraps realm 7's keys under
/// `kms/…/tenant-7…`, asks nothing of the default mount, and serves.
#[test]
fn the_servers_transit_keys_are_at_the_mount_and_under_the_prefix_the_file_names() {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.mount_transit("kms");
    let d = Dir::new("transit-mount");
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nadmin_step_up = false\n{}\n{}\n{}\n[keys]\nkeystore = {}\ncustodian = \"bao\"\n\
         transit_mount = \"kms\"\ntransit_prefix = \"tenant-\"\n",
        accounts(&d),
        bao_section(&bao, &d),
        pki().tls_section(),
        lit(&d.p("conf/keys")),
    ))
    .expect("parses");
    let addr = serve(sec);
    let mut alice = session(addr, "alice");
    ok(&mut alice, "CREATE (:Kept {v: 'under kms'})");
    assert_eq!(ok(&mut alice, "MATCH (n:Kept) RETURN n.v"), vec![vec![s("under kms")]]);
    let log = bao.log();
    assert!(
        log.iter().any(|l| l.starts_with("POST kms/encrypt/tenant-7")),
        "realm 7's keys were not wrapped at the configured mount, under the configured prefix: {log:?}"
    );
    assert!(!log.iter().any(|l| l.contains(" transit/")), "the default Transit mount was asked: {log:?}");
}

/// `[bao] namespace` is the namespace every request of the server's names,
/// and a customer-held key's `[[keys.tenant]] mount` and `namespace` are
/// where its key is asked: binding realm 7 to `acme` wraps its keys at
/// `acme-transit` in the namespace `acme-ns`, while the server's own requests
/// name `team-a`, and the realm reads its data under the customer's key.
#[test]
fn a_tenants_key_is_asked_at_its_mount_in_its_namespace_and_the_servers_in_its_own() {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.mount_transit("acme-transit");
    bao.create_key("acme-key");
    let d = Dir::new("tenant-mount");
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nadmin_step_up = false\n{}\n{}\n{}\n[keys]\nkeystore = {}\nunlock_file = {}\n\
         [[keys.tenant]]\nname = \"acme\"\nkey = \"acme-key\"\nrealm = 7\nmount = \"acme-transit\"\nnamespace = \"acme-ns\"\n",
        accounts(&d),
        bao_with(&bao, &d, "namespace = \"team-a\""),
        pki().tls_section(),
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
    ))
    .expect("parses");
    let addr = serve(sec);
    let mut alice = session(addr, "alice");
    ok(&mut alice, "CREATE (:Acme {v: 'held by the customer'})");
    let mut kate = session(addr, "kate");
    assert_eq!(ok(&mut kate, "BIND REALM 7 KEYS TO 'acme'")[0][1], s("bao:acme"));
    assert_eq!(ok(&mut alice, "MATCH (n:Acme) RETURN n.v"), vec![vec![s("held by the customer")]]);
    let log = bao.namespaced_log();
    let wrapped: Vec<&(String, Option<String>)> =
        log.iter().filter(|(l, _)| l == "POST acme-transit/encrypt/acme-key").collect();
    assert!(!wrapped.is_empty(), "the customer's key was not asked at its mount: {log:?}");
    assert!(
        wrapped.iter().all(|(_, ns)| ns.as_deref() == Some("acme-ns")),
        "the customer's key was asked outside its namespace: {wrapped:?}"
    );
    let own: Vec<&(String, Option<String>)> = log.iter().filter(|(l, _)| l == "GET auth/token/lookup-self").collect();
    assert!(
        !own.is_empty() && own.iter().all(|(_, ns)| ns.as_deref() == Some("team-a")),
        "the server's own requests did not name its namespace: {own:?}"
    );
    assert!(!log.iter().any(|(l, _)| l.contains(" transit/")), "the default Transit mount was asked: {log:?}");
}

/// `[bao.auth] mount`, `role_id` and `secret_id` are where and as what the
/// server logs in by AppRole: at `approle-engram`, with the role and secret
/// the verifier knows, the server logs in there and serves over keys its
/// OpenBao wraps; with a wrong role id, or a wrong secret id, its boot is
/// refused, and so is a login at a mount OpenBao has not enabled.
#[test]
fn the_server_logs_in_by_approle_at_the_mount_with_the_credentials_the_file_names() {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.mount_auth("approle-engram", "approle");
    bao.add_approle("engram-role", "the-secret");
    let d = Dir::new("approle-mount");
    let approle = |mount: &str, role_id: &str, secret: &str| {
        let secret_id = d.secret(&format!("secret-id-{role_id}-{secret}"), secret);
        format!(
            "[bao]\naddress = \"{}\"\nverify_every_secs = 1\n[bao.auth]\nmethod = \"approle\"\nmount = \"{mount}\"\n\
             role_id = \"{role_id}\"\nsecret_id = {secret_id}\n",
            bao.address()
        )
    };
    let with = |bao_section: String| {
        SecurityConfig::parse(&format!(
            "[auth]\nadmin_step_up = false\n{}\n{bao_section}\n{}\n[keys]\nkeystore = {}\ncustodian = \"bao\"\n",
            accounts(&d),
            pki().tls_section(),
            lit(&d.p("conf/keys")),
        ))
        .expect("parses")
    };
    for (mount, role_id, secret, why) in [
        ("approle-engram", "another-role", "the-secret", "a role id OpenBao does not know"),
        ("approle-engram", "engram-role", "a-wrong-secret", "a secret id that is not the role's"),
        ("approle-elsewhere", "engram-role", "the-secret", "a mount OpenBao has not enabled"),
    ] {
        let refused = engram_server::bao::connect(&with(approle(mount, role_id, secret)));
        assert!(refused.is_err(), "the server logged in with {why}");
    }
    let addr = serve(with(approle("approle-engram", "engram-role", "the-secret")));
    let mut alice = session(addr, "alice");
    ok(&mut alice, "CREATE (:Kept {v: 'logged in by approle'})");
    assert_eq!(ok(&mut alice, "MATCH (n:Kept) RETURN n.v"), vec![vec![s("logged in by approle")]]);
    assert!(
        bao.log().iter().any(|l| l == "POST auth/approle-engram/login"),
        "the server did not log in at the configured mount: {:?}",
        bao.log()
    );
}

/// `[bao.auth] role` and `jwt_file` are what the server logs in by
/// Kubernetes as: its service-account token read from the file, for the
/// role the file names, at the configured mount. A token OpenBao does not
/// know for the role, or a role it does not know, refuses the login.
#[test]
fn the_server_logs_in_by_kubernetes_as_the_role_with_the_token_the_file_names() {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.mount_auth("k8s", "kubernetes");
    bao.add_kubernetes("engram", "the-service-account-token");
    let d = Dir::new("kubernetes");
    let kubernetes = |role: &str, jwt: &str| {
        let file = d.p(&format!("secrets/jwt-{role}-{jwt}"));
        std::fs::write(&file, jwt).expect("the token file");
        SecurityConfig::parse(&format!(
            "[bao]\naddress = \"{}\"\n[bao.auth]\nmethod = \"kubernetes\"\nmount = \"k8s\"\nrole = \"{role}\"\n\
             jwt_file = {}\n",
            bao.address(),
            lit(&file)
        ))
        .expect("parses")
    };
    engram_server::bao::connect(&kubernetes("engram", "the-service-account-token")).expect("the login");
    assert!(
        bao.log().iter().any(|l| l == "POST auth/k8s/login"),
        "the server did not log in at the configured mount: {:?}",
        bao.log()
    );
    for (role, jwt, why) in [("engram", "another-token", "a token OpenBao does not know"), ("other", "the-service-account-token", "a role OpenBao does not know")] {
        assert!(engram_server::bao::connect(&kubernetes(role, jwt)).is_err(), "the server logged in with {why}");
    }
}

/// `[bao] timeout_secs` is the longest an OpenBao request may take: an
/// OpenBao answering in two seconds refuses a boot whose timeout is one, at
/// about the second, and serves one whose timeout is five.
#[test]
fn an_openbao_request_waits_no_longer_than_the_files_timeout() {
    for (timeout, answers) in [(1, false), (5, true)] {
        let bao = MockBao::start(Duration::from_secs(3600));
        bao.set_delay(Duration::from_secs(2));
        let d = Dir::new("bao-timeout");
        let sec = SecurityConfig::parse(&bao_with(&bao, &d, &format!("timeout_secs = {timeout}"))).expect("parses");
        let started = Instant::now();
        let connected = engram_server::bao::connect(&sec);
        let took = started.elapsed();
        if answers {
            connected.unwrap_or_else(|e| panic!("a two-second answer was refused under a five-second timeout: {e}"));
        } else {
            assert!(connected.is_err(), "a two-second answer was taken under a one-second timeout");
            assert!(took < Duration::from_millis(1900), "the one-second timeout waited {took:?}");
        }
    }
}

/// The stand-in's sockets made TLS sessions under `authority`'s server
/// certificate, which names 127.0.0.1.
fn over_tls(authority: &Arc<engram_test_tls::Authority>) -> mock::Wrap {
    let authority = Arc::clone(authority);
    Arc::new(move |sock| authority.accept(sock).map(|tls| Box::new(tls) as Box<dyn mock::Conn>))
}

/// `[bao] ca` is the authority an https OpenBao is verified against, and
/// the only one. An OpenBao served over TLS under a certificate of its own
/// authority is logged in to with `ca` naming that authority, and a server
/// whose every key it wraps serves. Named another authority — the one the
/// server's own certificate is from — the handshake fails, nothing is asked
/// of it, and the connection is refused; with no `ca`, an https address is
/// refused as the file is read.
#[test]
fn an_https_openbao_is_verified_against_the_authority_bao_ca_names() {
    let authority = Arc::new(engram_test_tls::Authority::new("OpenBao's authority"));

    let elsewhere = MockBao::start_over(Duration::from_secs(3600), over_tls(&authority));
    assert!(elsewhere.address().starts_with("https://"), "the stand-in is not served over https");
    let d = Dir::new("bao-ca-other");
    let sec = SecurityConfig::parse(&bao_with(&elsewhere, &d, &format!("ca = {}", lit(&pki().ca_file()))))
        .expect("parses");
    assert!(
        engram_server::bao::connect(&sec).is_err(),
        "an OpenBao whose certificate the ca does not verify was logged in to"
    );
    // The stand-in counts the handshake once its side of it has failed too,
    // which can be just after the client gave up.
    let deadline = Instant::now() + Duration::from_secs(10);
    while elsewhere.handshakes_failed() == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        elsewhere.handshakes_failed() >= 1,
        "the server never tried the OpenBao, so its ca was not what refused it"
    );
    assert!(elsewhere.log().is_empty(), "a request reached an OpenBao the ca does not verify: {:?}", elsewhere.log());
    let told = match SecurityConfig::parse(&bao_with(&elsewhere, &d, "")) {
        Ok(_) => panic!("an https OpenBao with no ca was accepted"),
        Err(e) => e.to_string(),
    };
    assert!(told.contains("bao.ca"), "the refusal does not name bao.ca: {told}");

    let bao = MockBao::start_over(Duration::from_secs(3600), over_tls(&authority));
    let d = Dir::new("bao-ca");
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nadmin_step_up = false\n{}\n{}\n{}\n[keys]\nkeystore = {}\ncustodian = \"bao\"\n",
        accounts(&d),
        bao_with(&bao, &d, &format!("ca = {}", lit(&authority.ca_file()))),
        pki().tls_section(),
        lit(&d.p("conf/keys")),
    ))
    .expect("parses");
    let addr = serve(sec);
    let mut alice = session(addr, "alice");
    ok(&mut alice, "CREATE (:Kept {v: 'wrapped over https'})");
    assert_eq!(ok(&mut alice, "MATCH (n:Kept) RETURN n.v"), vec![vec![s("wrapped over https")]]);
    let log = bao.log();
    assert!(
        log.iter().any(|l| l.starts_with("POST transit/encrypt/")),
        "realm 7's keys were not wrapped by the OpenBao verified against its ca: {log:?}"
    );
    assert_eq!(bao.handshakes_failed(), 0, "a handshake with the OpenBao failed under its own ca");
}

/// `[tls.bao_pki] mount` is the PKI mount the server's certificate is
/// issued from: at `pki-engram`, the server asks there, and serves the
/// certificate it was given.
#[test]
fn the_servers_certificate_is_issued_from_the_pki_mount_the_file_names() {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.mount_pki("pki-engram");
    let d = Dir::new("pki-mount");
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nmode = \"off\"\n{}\n[tls]\n[tls.bao_pki]\nmount = \"pki-engram\"\nrole = \"engram\"\n\
         common_name = \"localhost\"\nalt_names = [\"localhost\", \"127.0.0.1\"]\nttl = \"1h\"\n",
        bao_section(&bao, &d),
    ))
    .expect("parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    let leaf = leaf_served(addr, &pki_client(&bao));
    assert!(!leaf.is_empty(), "no certificate was served");
    let log = bao.log();
    assert!(log.iter().any(|l| l == "POST pki-engram/sign/engram"), "the certificate was not asked of the configured mount: {log:?}");
    assert!(!log.iter().any(|l| l.starts_with("POST pki/")), "the default PKI mount was asked: {log:?}");
}

/// Copy every file of `from` into `to`, made if absent: a directory as a
/// snapshot of the disk holds it. A lock is a process's, never copied.
fn copy_files(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("dir");
    for e in std::fs::read_dir(from).expect("read the directory") {
        let e = e.expect("an entry");
        if e.file_name().to_string_lossy().ends_with(".lock") || !e.path().is_file() {
            continue;
        }
        std::fs::copy(e.path(), to.join(e.file_name())).expect("copy a file");
    }
}

/// A host that rolls its whole disk back puts the key table back with its
/// ledger and every witness, and nothing on the disk shows it: the ledger
/// and the data directory's witness are as old as the table. With
/// `custodian = "bao"` the table's generation is recorded in OpenBao too,
/// with check-and-set, at every change (remediation plan L-1225), and
/// OpenBao is outside the host: the next start finds the table behind it,
/// treats it as restored — every fence closed, realm 7 moved to a fresh
/// generation before anything is sealed — and serves what was sealed
/// before. A check-and-set that finds the record moved by another writer is
/// refused, and the operator's line says so by name.
#[test]
fn a_whole_disk_rolled_back_under_openbao_is_caught_as_a_restored_key_table() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let d = Dir::new("rollback");
    let config = d.p("conf/engram.toml");
    std::fs::write(
        &config,
        format!(
            "[auth]\nadmin_step_up = false\n{}\n{}\n{}\n[keys]\nkeystore = {}\ncustodian = \"bao\"\n\n[[namespace]]\nrealm = 7\nnamespace = 1\n",
            accounts(&d),
            bao_section(&bao, &d),
            pki().tls_section(),
            lit(&d.p("conf/keys")),
        ),
    )
    .expect("config");
    let mut p = Proc::start(&config, &d.p("data"));
    let addr = p.addr();
    ok(&mut session(addr, "alice"), "CREATE (:Kept {v: 'before the snapshot'})");
    p.kill();
    // The whole disk, as a snapshot holds it: the keys directory, the
    // table's ledger in it, and the data directory with the table's witness.
    copy_files(&d.p("conf"), &d.p("snap/conf"));
    copy_files(&d.p("data"), &d.p("snap/data"));

    // The table moves on: a rotation, and values sealed under it.
    let mut p = Proc::start(&config, &d.p("data"));
    let addr = p.addr();
    ok(&mut session(addr, "kate"), "ROTATE KEYS FOR REALM 7");
    ok(&mut session(addr, "alice"), "CREATE (:Kept {v: 'after the snapshot'})");
    p.kill();

    // The whole disk rolled back.
    copy_files(&d.p("snap/conf"), &d.p("conf"));
    copy_files(&d.p("snap/data"), &d.p("data"));
    let mut p = Proc::start(&config, &d.p("data"));
    let addr = p.addr();
    let caught = p.line_with("OpenBao records it written at generation");
    assert!(caught.contains("restored table"), "the boot did not take the table for a restored one: {caught}");
    let moved = p.line_with("live realm(s) moved to a fresh generation");
    assert!(moved.contains("realm 7 to generation"), "realm 7 was not moved off its rewound key: {moved}");
    let mut alice = session(addr, "alice");
    assert_eq!(
        ok(&mut alice, "MATCH (n:Kept) RETURN n.v"),
        vec![vec![s("before the snapshot")]],
        "what was sealed before the snapshot opens"
    );
    ok(&mut alice, "CREATE (:Kept {v: 'after the rollback'})");

    // Another writer moves the record: the next change of the key table is
    // refused at its check-and-set, by name.
    let path = "engram-realm-key-table";
    let held = bao.kv(path).expect("the table's generation is recorded in OpenBao");
    assert!(held.contains_key("generation"), "{held:?}");
    // With each tenant's newest column generation beside it (L-1677), in a
    // secret of its own, which a change sends only once a column key was made
    // (L-1777): none here, and the boot that caught the rollback read the
    // record it wrote.
    assert_eq!(held.get("columns_apart").map(String::as_str), Some("1"), "{held:?}");
    let columns = bao.kv(&format!("{path}-columns")).expect("the column key generations are recorded beside it");
    assert_eq!(columns.get("columns").map(String::as_str), Some(""), "{columns:?}");
    bao.put_kv(path, &[("generation", "999999")]);
    let refused = run_told(&mut session(addr, "kate"), "ROTATE KEYS FOR REALM 7");
    assert!(refused.is_err(), "a change of the key table was made over another writer's record: {refused:?}");
    let line = p.line_with("check-and-set");
    assert!(
        line.contains("moved by another writer") && line.contains(path),
        "the refusal does not say the record was moved by another writer: {line}"
    );
}

/// The configuration the key-table anchor tests serve: realm 7 under the
/// server's own OpenBao Transit keys, the key table's generation recorded in
/// OpenBao (remediation plan L-1225).
fn anchored_config(bao: &MockBao, d: &Dir) -> PathBuf {
    let config = d.p("conf/engram.toml");
    std::fs::write(
        &config,
        format!(
            "[auth]\nadmin_step_up = false\n{}\n{}\n{}\n[keys]\nkeystore = {}\ncustodian = \"bao\"\n\n[[namespace]]\nrealm = 7\nnamespace = 1\n",
            accounts(d),
            bao_section(bao, d),
            pki().tls_section(),
            lit(&d.p("conf/keys")),
        ),
    )
    .expect("config");
    config
}

/// A deployment whose KV version 2 mount has another name than `secret`
/// records its key table's generation there (L-1563): `[keys] anchor_mount`
/// names it, and the record is `<anchor_mount>/data/<transit_prefix>key-table`.
/// The mount was fixed at `secret`, so such a deployment could not anchor:
/// its boot was refused, for a record at a mount OpenBao does not serve.
#[test]
fn a_key_table_is_anchored_at_the_kv_mount_the_file_names() {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.mount_kv("kv-eu");
    let d = Dir::new("anchor-mount");
    let config = d.p("conf/engram.toml");
    std::fs::write(
        &config,
        format!(
            "[auth]\nadmin_step_up = false\n{}\n{}\n{}\n[keys]\nkeystore = {}\ncustodian = \"bao\"\nanchor_mount = \"kv-eu\"\n\n[[namespace]]\nrealm = 7\nnamespace = 1\n",
            accounts(&d),
            bao_section(&bao, &d),
            pki().tls_section(),
            lit(&d.p("conf/keys")),
        ),
    )
    .expect("config");
    let mut p = Proc::start(&config, &d.p("data"));
    let addr = p.addr();
    ok(&mut session(addr, "alice"), "CREATE (:Kept {v: 'anchored'})");
    let held = bao
        .kv_at("kv-eu", "engram-realm-key-table")
        .expect("the key table's generation is not recorded at the mount the file names");
    assert!(held.contains_key("generation"), "{held:?}");
    assert_eq!(bao.kv("engram-realm-key-table"), None, "recorded at `secret` as well");
}

/// A key table's record in OpenBao keeps each tenant's newest column key
/// generation in a secret of its own beside it, `<record>-columns`, written
/// only when a column key was made (L-1777): a change that makes none — a
/// rotation of a tenant's data key here — writes the generation alone. Each
/// change sent every tenant's, about eight bytes a tenant that has had a
/// column key, 80 KB at 10,000. Where the server's policy grants it the
/// record alone, as one written for an earlier build may, the column
/// generations are written in the record with every generation, as before,
/// and the server says once what to grant.
#[test]
fn a_key_tables_column_generations_are_recorded_beside_its_generation_and_in_it_where_the_policy_grants_no_more() {
    let path = "engram-realm-key-table";
    let columns = format!("secret/data/{path}-columns");
    for denied in [false, true] {
        let bao = MockBao::start(Duration::from_secs(3600));
        bao.deny_key(&columns, denied);
        let d = Dir::new(if denied { "anchor-columns-in-the-record" } else { "anchor-columns-apart" });
        let config = anchored_config(&bao, &d);
        let mut p = Proc::start(&config, &d.p("data"));
        let addr = p.addr();
        ok(&mut session(addr, "tad"), "CREATE COLUMN KEY hr ON GRAPH 7/1");
        let written = |bao: &MockBao| bao.log().iter().filter(|l| l.starts_with("POST") && l.ends_with(&columns)).count();
        let before = written(&bao);
        let rotated = run_told(&mut session(addr, "kate"), "ROTATE KEYS FOR REALM 7");
        assert!(rotated.is_ok(), "denied {denied}: a rotation was refused: {rotated:?}");
        let held = bao.kv(path).expect("the table's generation is recorded in OpenBao");
        let realm_7 = |c: Option<&String>| c.is_some_and(|c| c.split(',').any(|pair| pair.starts_with("7:")));
        if denied {
            assert!(
                realm_7(held.get("columns")) && !held.contains_key("columns_apart"),
                "a server refused the secret beside its record did not keep realm 7's column generation in it: {held:?}"
            );
            let told = p.line_with("OpenBao refused this server the secret");
            assert!(told.contains(&columns) && told.contains("Grant"), "the server did not say what to grant: {told}");
        } else {
            assert_eq!(held.get("columns_apart").map(String::as_str), Some("1"), "{held:?}");
            assert!(!held.contains_key("columns"), "the record carries the column generations kept beside it: {held:?}");
            let beside = bao.kv(&format!("{path}-columns")).expect("the column generations are recorded beside it");
            assert!(realm_7(beside.get("columns")), "realm 7's column generation is not recorded beside the record: {beside:?}");
            assert!(before > 0, "the control: the column key's making wrote the column generations");
            assert_eq!(written(&bao), before, "a change that made no column key wrote the column generations again");
        }
    }
}

/// The offline keyed export of a directory one of whose tenants' keys cannot
/// be had — the tenant's Transit key refused, as a customer revoking access
/// or a key manager down leaves it — is refused by name, with nothing
/// written (the review of L-1530). The replay of a directory's log kept such
/// a record sealed, as a server's boot does so as to serve every other
/// tenant, and the export then read the directory under no key view: what
/// it exported was not told to be short of a tenant, and a read of a value
/// it could not open was a panic, where the replay had named the key.
#[test]
fn an_offline_export_of_a_directory_a_tenants_key_cannot_be_had_for_is_refused_by_name() {
    use engram_server::dataset::{DatasetError, Format, export_keyed};
    let bao = MockBao::start(Duration::from_secs(3600));
    let d = Dir::new("export-key-refused");
    let config = anchored_config(&bao, &d);
    let mut p = Proc::start(&config, &d.p("data"));
    ok(&mut session(p.addr(), "alice"), "CREATE (:Kept {v: 'sealed under realm 7'})");
    p.kill();

    bao.deny_key("engram-realm-7", true);
    let sec = engram_server::config::SecurityConfig::load(&config).expect("the configuration loads");
    let out = d.p("kept.parquet");
    match export_keyed(&d.p("data"), &out, "Kept", None, None, Format::Parquet, &sec) {
        Err(DatasetError::Keys(why)) => assert!(
            why.contains("does not replay") && why.contains("Unavailable"),
            "the export was refused, but not for a key that cannot be had: {why}"
        ),
        other => panic!("an export of a directory whose realm-7 key could not be had was not refused by name: {other:?}"),
    }
    assert!(!out.exists(), "a refused export wrote its file");
    // The key back, the export is made.
    bao.deny_key("engram-realm-7", false);
    export_keyed(&d.p("data"), &out, "Kept", None, None, Format::Parquet, &sec).expect("the export, the key back");
}

/// A KV mount of several segments, one of them `data` — `team/data` — holds
/// the key table's anchor as any other (the review of L-1563): its record
/// is `team/data/data/engram-realm-key-table`, and its metadata, read when a
/// deleted record's read carries none, `team/data/metadata/…`. The client
/// split the path at its first `/data/` and asked `team/metadata/data/…`,
/// found nothing, took the deleted record's version for 0, and the boot's
/// check-and-set naming it was refused as another writer's move, at every
/// start. The boot takes the table for restored, writes the record afresh at
/// the version the delete kept, and serves.
#[test]
fn a_key_table_anchor_at_a_mount_with_a_data_segment_is_read_at_its_own_metadata() {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.mount_kv("team/data");
    bao.answer_deleted_without_metadata(true);
    let d = Dir::new("anchor-data-mount");
    let config = d.p("conf/engram.toml");
    std::fs::write(
        &config,
        format!(
            "[auth]\nadmin_step_up = false\n{}\n{}\n{}\n[keys]\nkeystore = {}\ncustodian = \"bao\"\nanchor_mount = \"team/data\"\n\n[[namespace]]\nrealm = 7\nnamespace = 1\n",
            accounts(&d),
            bao_section(&bao, &d),
            pki().tls_section(),
            lit(&d.p("conf/keys")),
        ),
    )
    .expect("config");
    let mut p = Proc::start(&config, &d.p("data"));
    ok(&mut session(p.addr(), "alice"), "CREATE (:Kept {v: 'before the delete'})");
    assert!(
        bao.kv_at("team/data", "engram-realm-key-table").is_some(),
        "the fixture: the record is at the mount the file names"
    );
    p.kill();

    bao.delete_kv_at("team/data", "engram-realm-key-table");
    let mut p = Proc::start(&config, &d.p("data"));
    let addr = p.addr();
    let caught = p.line_with("nothing is there now");
    assert!(caught.contains("restored table"), "the boot did not take the table for a restored one: {caught}");
    let mut alice = session(addr, "alice");
    assert_eq!(
        ok(&mut alice, "MATCH (n:Kept) RETURN n.v"),
        vec![vec![s("before the delete")]],
        "what was sealed before the delete opens"
    );
    assert!(
        bao.kv_at("team/data", "engram-realm-key-table").is_some_and(|f| f.contains_key("generation")),
        "the record was not written afresh at the mount the file names"
    );
}

/// A key table anchored at one KV mount, served after `[keys] anchor_mount`
/// names another, is treated as restored, and the boot names both places
/// (the review of L-1563). The new mount holds nothing, and the table was
/// taken for one never anchored: the setting came from the configuration, so
/// a disk rolled back together with a moved mount — a volume snapshot put
/// back while the configuration comes from elsewhere — was served as
/// current, its fences rewound and the nonce streams past them handed out
/// again, with nothing said. What was sealed before the move opens, and the
/// boot after it, the record written at the new mount, finds the table
/// current.
#[test]
fn a_key_table_anchored_at_one_mount_and_served_at_another_is_treated_as_restored() {
    let bao = MockBao::start(Duration::from_secs(3600));
    bao.mount_kv("kv-eu");
    let d = Dir::new("anchor-moved");
    let config = d.p("conf/engram.toml");
    let write_config = |mount: Option<&str>| {
        std::fs::write(
            &config,
            format!(
                "[auth]\nadmin_step_up = false\n{}\n{}\n{}\n[keys]\nkeystore = {}\ncustodian = \"bao\"\n{}\n[[namespace]]\nrealm = 7\nnamespace = 1\n",
                accounts(&d),
                bao_section(&bao, &d),
                pki().tls_section(),
                lit(&d.p("conf/keys")),
                mount.map(|m| format!("anchor_mount = \"{m}\"\n")).unwrap_or_default(),
            ),
        )
        .expect("config")
    };
    write_config(None);
    let mut p = Proc::start(&config, &d.p("data"));
    ok(&mut session(p.addr(), "alice"), "CREATE (:Kept {v: 'before the move'})");
    assert!(bao.kv("engram-realm-key-table").is_some(), "the fixture: anchored at `secret`");
    p.kill();

    write_config(Some("kv-eu"));
    let mut p = Proc::start(&config, &d.p("data"));
    let addr = p.addr();
    let caught = p.line_with("where nothing is recorded");
    assert!(
        caught.contains("restored table")
            && caught.contains("secret/data/engram-realm-key-table")
            && caught.contains("kv-eu/data/engram-realm-key-table"),
        "the boot did not treat a key table whose anchor moved as restored, naming both places: {caught}"
    );
    let mut alice = session(addr, "alice");
    assert_eq!(
        ok(&mut alice, "MATCH (n:Kept) RETURN n.v"),
        vec![vec![s("before the move")]],
        "what was sealed before the move opens"
    );
    ok(&mut alice, "CREATE (:Kept {v: 'after the move'})");
    assert!(
        bao.kv_at("kv-eu", "engram-realm-key-table").is_some_and(|f| f.contains_key("generation")),
        "the record was not written at the new mount"
    );
    p.kill();

    let mut p = Proc::start(&config, &d.p("data"));
    let mut alice = session(p.addr(), "alice");
    assert_eq!(ok(&mut alice, "MATCH (n:Kept) RETURN count(n)"), vec![vec![Value::Int(2)]]);
    p.settle();
    assert!(
        !p.said.iter().any(|l| l.contains("where nothing is recorded") || l.contains("OpenBao records it written")),
        "the boot after the record was written at the new mount took the table for a restored one: {:?}",
        p.said
    );
}

/// A check-and-set write of the key table's generation that OpenBao made,
/// and whose answer never reached the server — a timeout, a reset — leaves
/// the record a version past what the server holds. Every later change of
/// the key table named the old version and was refused as another writer's
/// move, until a restart, after one network fault (the review of
/// remediation plan L-1225). The record carries the server's own mark, so
/// the server reads it again, finds its own write there, and goes on: the
/// change whose answer was lost succeeds, and so does every change after it.
/// Another writer's record is still refused.
#[test]
fn a_key_table_change_whose_anchor_answer_was_lost_does_not_stop_the_next() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let d = Dir::new("anchor-lost-answer");
    let config = anchored_config(&bao, &d);
    let mut p = Proc::start(&config, &d.p("data"));
    let addr = p.addr();
    ok(&mut session(addr, "alice"), "CREATE (:Kept {v: 'before'})");
    let path = "engram-realm-key-table";
    let before = bao.kv(path).expect("the table's generation is recorded in OpenBao");
    assert!(before.contains_key("writer"), "the record carries no writer's mark: {before:?}");

    bao.drop_next_answer(&format!("secret/data/{path}"));
    let rotated = run_told(&mut session(addr, "kate"), "ROTATE KEYS FOR REALM 7");
    assert!(rotated.is_ok(), "a change whose anchor write OpenBao made, its answer lost, was refused: {rotated:?}");
    let after = bao.kv(path).expect("recorded");
    assert_ne!(after.get("generation"), before.get("generation"), "the lost answer's write was not made");
    for _ in 0..2 {
        let next = run_told(&mut session(addr, "kate"), "ROTATE KEYS FOR REALM 7");
        assert!(next.is_ok(), "a change after a lost answer was refused: {next:?}");
    }
    ok(&mut session(addr, "alice"), "CREATE (:Kept {v: 'after'})");

    // Another writer's record is refused, as before.
    bao.put_kv(path, &[("generation", "999999")]);
    let refused = run_told(&mut session(addr, "kate"), "ROTATE KEYS FOR REALM 7");
    assert!(refused.is_err(), "a change of the key table was made over another writer's record: {refused:?}");
    let line = p.line_with("check-and-set");
    assert!(line.contains("moved by another writer"), "{line}");
}

/// `bao kv delete`, OpenBao's default delete, takes the key table's recorded
/// generation away and keeps the secret's versions: a read answers 404 with
/// the deleted version's metadata, and a check-and-set write naming version
/// 0 is refused. The server read the 404 as nothing ever written, named 0,
/// and refused its own boot at every start until the secret's metadata was
/// deleted by hand (the review of remediation plan L-1225). A record deleted
/// is one the table records writing and does not find: the boot treats the
/// table as restored, says so, writes the record afresh at the version the
/// delete kept, and serves; the boot after it finds it current.
#[test]
fn a_deleted_key_table_anchor_is_written_afresh_at_the_version_its_delete_kept() {
    let bao = MockBao::start(Duration::from_secs(3600));
    let d = Dir::new("anchor-deleted");
    let config = anchored_config(&bao, &d);
    let mut p = Proc::start(&config, &d.p("data"));
    let addr = p.addr();
    ok(&mut session(addr, "alice"), "CREATE (:Kept {v: 'before the delete'})");
    p.kill();

    let path = "engram-realm-key-table";
    bao.delete_kv(path);
    assert!(bao.kv(path).is_none(), "the fixture: the record is deleted");
    let mut p = Proc::start(&config, &d.p("data"));
    let addr = p.addr();
    let caught = p.line_with("nothing is there now");
    assert!(caught.contains("restored table"), "the boot did not take the table for a restored one: {caught}");
    let mut alice = session(addr, "alice");
    assert_eq!(
        ok(&mut alice, "MATCH (n:Kept) RETURN n.v"),
        vec![vec![s("before the delete")]],
        "what was sealed before the delete opens"
    );
    ok(&mut alice, "CREATE (:Kept {v: 'after the delete'})");
    assert!(bao.kv(path).is_some_and(|f| f.contains_key("generation")), "the record was not written afresh");
    p.kill();

    let mut p = Proc::start(&config, &d.p("data"));
    let addr = p.addr();
    let mut alice = session(addr, "alice");
    assert_eq!(ok(&mut alice, "MATCH (n:Kept) RETURN count(n)"), vec![vec![Value::Int(2)]]);
    p.settle();
    assert!(
        !p.said.iter().any(|l| l.contains("nothing is there now") || l.contains("OpenBao records it written")),
        "the boot after the record was written afresh took the table for a restored one: {:?}",
        p.said
    );
}

// ─── Against a live OpenBao ─────────────────────────────────────────────────

/// The `[keys]` section of a server whose every key the live OpenBao wraps,
/// on its mount, under `prefix`, with the key table in `d` and its record on
/// the live KV mount.
fn live_keys(live: &LiveBao, d: &Dir, prefix: &str) -> String {
    format!(
        "[keys]\nkeystore = {}\ncustodian = \"bao\"\ntransit_mount = \"{}\"\ntransit_prefix = \"{prefix}\"\n{}",
        lit(&d.p("conf/keys")),
        live.mount,
        live.anchor_line()
    )
}

/// The shipped binary over a live OpenBao that wraps its every key: at the
/// mount and under the prefix the file names, over https verified against
/// the authority `bao.ca` names, with the token read from its variable. No
/// keystore file is made, and the key table's rows are the live Transit's
/// ciphertexts. Realm 7's value is read back across a restart. Then a shred
/// under dual control, one key administrator asking and another approving,
/// deletes realm 7's Transit key and its namespace's from the live OpenBao,
/// and realm 7 reads nothing more, while realm 8's key stays and realm 8
/// reads what it wrote.
#[test]
fn the_shipped_server_over_a_live_openbao_serves_across_a_restart_and_its_shred_deletes_the_realms_keys() {
    let Some(live) = live_bao::from_env() else {
        return;
    };
    let prefix = format!("engram-live-{}-restart-", std::process::id());
    let (seven, seven_ns, eight) = (format!("{prefix}7"), format!("{prefix}7-ns-1"), format!("{prefix}8"));
    let _leftovers = live
        .leftovers(&prefix, &server_transit_keys(&prefix))
        .and_secrets(&[engram_server::at_rest::key_table_anchor_path(&live.kv, &prefix)]);
    let d = Dir::new("live-root");
    let config = d.p("conf/engram.toml");
    std::fs::write(
        &config,
        format!(
            "[auth]\nadmin_step_up = false\n{}\n{}\n{}\n{}\n[[namespace]]\nrealm = 7\nnamespace = 1\n",
            accounts(&d),
            live.section(),
            pki().tls_section(),
            live_keys(&live, &d, &prefix),
        ),
    )
    .expect("config");

    let mut p = Proc::start(&config, &d.p("data"));
    let addr = p.addr();
    let mut alice = session(addr, "alice");
    ok(&mut alice, "CREATE (:Kept {v: 'across the restart'})");
    let mut bob = session(addr, "bob");
    ok(&mut bob, "CREATE (:Other {v: 'the neighbour'})");
    drop((alice, bob));
    p.kill();
    assert!(!d.p("conf/keys").exists(), "no keystore file: the root key is OpenBao's");
    let table = std::fs::read(d.p("conf/keys.table")).expect("only the table of wrapped keys");
    assert!(
        table.windows(7).any(|w| w == b"vault:v"),
        "no row of the key table is a Transit ciphertext: the live OpenBao wrapped nothing"
    );
    for key in [&seven, &seven_ns, &eight] {
        live.holds(key, "the premise: the server made its Transit keys under the prefix the file names");
    }

    let mut p = Proc::start(&config, &d.p("data"));
    let addr = p.addr();
    let mut alice = session(addr, "alice");
    assert_eq!(ok(&mut alice, "MATCH (n:Kept) RETURN n.v"), vec![vec![s("across the restart")]]);

    // The shred, under dual control: one key administrator's word is a
    // request, and a second one's approval runs it.
    let mut kate = session(addr, "kate");
    let rows = ok(&mut kate, "DESTROY KEYS FOR REALM 7");
    assert_eq!(rows[0][1], s("pending"), "one key administrator's word is a request: {rows:?}");
    let Value::Str(id) = rows[0][0].clone() else {
        panic!("a request id: {rows:?}");
    };
    assert!(run(&mut kate, &format!("APPROVE REQUEST '{id}'")).is_err(), "not by the requester");
    let mut omar = session(addr, "omar");
    let done = ok(&mut omar, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(done[0][1], s("executed"), "{done:?}");
    live.lacks(&seven, "realm 7's shred");
    live.lacks(&seven_ns, "realm 7's shred, of its namespace's key");
    live.holds(&eight, "realm 8's key went with realm 7's shred");
    assert!(run(&mut alice, "MATCH (n:Kept) RETURN n.v").is_err(), "realm 7 still reads after its shred");
    let mut bob = session(addr, "bob");
    assert_eq!(ok(&mut bob, "MATCH (n:Other) RETURN n.v"), vec![vec![s("the neighbour")]]);
    p.kill();
}

/// The live form of `a_key_table_backup_from_before_a_namespace_drop_opens_nothing_under_openbao`:
/// `DROP NAMESPACE`, asked by one key administrator and approved by another,
/// deletes the namespace's own Transit key from a live OpenBao. A copy of the
/// key table taken before the drop, opened with the live OpenBao, unwraps
/// neither the namespace's key, nor what its values were sealed under, nor
/// the column key of its graph, which the namespace's Transit key wraps too
/// (remediation plan L-864), while the realm's own key still unwraps from it:
/// the realm was not shredded, and its Transit key is still there.
#[test]
fn a_namespace_dropped_through_the_server_takes_its_transit_key_from_a_live_openbao() {
    let Some(live) = live_bao::from_env() else {
        return;
    };
    let prefix = format!("engram-live-{}-nsdrop-", std::process::id());
    let (realm_key, ns_key) = (format!("{prefix}7"), format!("{prefix}7-ns-1"));
    let _leftovers = live
        .leftovers(&prefix, &server_transit_keys(&prefix))
        .and_secrets(&[engram_server::at_rest::key_table_anchor_path(&live.kv, &prefix)]);
    let d = Dir::new("live-nsdrop");
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nadmin_step_up = false\n{}\n{}\n{}\n{}\n[[namespace]]\nrealm = 7\nnamespace = 1\n",
        accounts(&d),
        live.section(),
        pki().tls_section(),
        live_keys(&live, &d, &prefix),
    ))
    .expect("parses");
    let (custodian, _) = engram_server::bao::custodians(sec.keys.as_ref().expect("keys")).expect("the custodians");
    let custodian = custodian.expect("the live OpenBao wraps every key");
    let addr = serve(sec);
    let mut alice = session(addr, "alice");
    ok(&mut alice, "CREATE (:Kept {v: 'in namespace 1'})");
    live.holds(&ns_key, "the premise: namespace 1's first write made its Transit key");
    let mut tad = session(addr, "tad");
    ok(&mut tad, "CREATE COLUMN KEY hr ON GRAPH 7/1");
    let backup = d.p("conf/backup.table");
    std::fs::copy(d.p("conf/keys.table"), &backup).expect("the backup of the key table");

    let mut kate = session(addr, "kate");
    let rows = ok(&mut kate, "DROP NAMESPACE 1 FOR REALM 7");
    let Value::Str(id) = rows[0][0].clone() else {
        panic!("a request id: {rows:?}");
    };
    let mut omar = session(addr, "omar");
    ok(&mut omar, &format!("APPROVE REQUEST '{id}'"));
    live.lacks(&ns_key, "namespace 1's drop");
    live.holds(&realm_key, "the realm's key went with its namespace's drop");

    // The copy, opened by whoever holds it: its rows, and the live OpenBao.
    let table = engram_keystore::FileKeyTable::open_read_only(&backup).expect("the backup's table");
    let ring = engram_crypto::KeyRing::new(
        custodian,
        Arc::new(table),
        Arc::new(engram_crypto::SystemKeyRng::new()),
        engram_crypto::KeyRingConfig::default(),
    );
    let epoch = ring.current_epoch(Realm(7)).expect("the backup holds realm 7's generation");
    let own = ring.key(engram_crypto::KeyId::namespace(Realm(7), Namespace(1))).map(|_| ());
    assert!(
        matches!(own, Err(engram_crypto::KeyError::Unavailable { .. })),
        "a key-table backup from before the drop unwrapped namespace 1's key through the live OpenBao: {own:?}"
    );
    assert!(
        ring.key(engram_crypto::KeyId::in_namespace(Realm(7), Namespace(1), epoch)).is_err(),
        "the backup derived the key namespace 1's values were sealed under"
    );
    let hr = engram_crypto::KeyId::column(Realm(7), Namespace(1), engram_crypto::KeyEpoch(engram_crypto::COLUMN_EPOCHS.start));
    let unwrapped = ring.key(hr).map(|_| ());
    assert!(
        matches!(unwrapped, Err(engram_crypto::KeyError::Unavailable { .. })),
        "a key-table backup from before the drop unwrapped the dropped graph's column key through the live \
         OpenBao: {unwrapped:?}"
    );
    assert!(
        ring.key(engram_crypto::KeyId::new(Realm(7), epoch)).is_ok(),
        "the control: the realm's own key unwraps from the same backup through the live OpenBao"
    );
}
