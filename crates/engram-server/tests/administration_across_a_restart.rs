#![allow(clippy::disallowed_methods)]
//! Administration in the shipped binary (security milestone §4.6): the
//! catalogue a statement writes survives a restart and names nothing on disk,
//! and a server with no security administrator mints a one-shot bootstrap
//! token — delivered once in an owner-only file, spent by one session, and
//! never minted again once an administrator exists. What a statement takes
//! back stays taken back across an opt-in to encryption at rest, which
//! changes how the catalogue's rows are keyed (H12).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use engram_authz::{AUTHZ_NS, Action, CatalogueRow, Effect, Grant, Resource};
use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{KeyPrefix, Namespace, Partition, Realm};
use engram_server::at_rest::prepare;
use engram_server::config::SecurityConfig;
use engram_test_tls::{Stream, pki};
use engram_store::{
    NamespaceRegistry, NamespaceRole, SYSTEM_REALM, Store, StoredValue, SystemWrite, system_commit,
};

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let root = std::env::temp_dir().join(format!("engram-admin-bin-{tag}-{}", std::process::id()));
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
    /// realm 7 served. The server serves TLS, as a deployment does: these
    /// tests administer, and present the bootstrap token, over it.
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
        Self::start_with(config, data, &[])
    }

    /// [`Server::start`] with `flags` on its command line too.
    fn start_with(config: &Path, data: &Path, flags: &[&str]) -> Server {
        Self::start_in(config, data, "--data-dir", flags)
    }

    /// [`Server::start_with`], `data` served in `mode`: `--data-dir` or
    /// `--paged-dir`.
    fn start_in(config: &Path, data: &Path, mode: &str, flags: &[&str]) -> Server {
        // The operator step after a kill: the dead server's lock (see the
        // durability lane).
        let _ = std::fs::remove_file(data.join(engram_store::dirlock::LOCK_FILE));
        let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .arg("127.0.0.1:0")
            .arg(mode)
            .arg(data)
            .arg("--config")
            .arg(config)
            .args(flags)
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
    /// within `within` ([`Server::next_matching`]).
    fn wait_for(&mut self, needle: &str, within: Duration) -> String {
        match self.next_matching(needle, within) {
            Some(l) => l,
            None => {
                let _ = self.child.kill();
                panic!("the server never said {needle:?}:\n{}", self.said.join("\n"));
            }
        }
    }

    /// The first line containing `needle` the server has said, or says
    /// within `within`: what its boot says, a bootstrap token's minting and
    /// a weakened default among it, comes before `listening on` (ledger
    /// L-1631), and a boot that did not say it is held to that too.
    fn next_matching(&mut self, needle: &str, within: Duration) -> Option<String> {
        if let Some(l) = self.said.iter().find(|l| l.contains(needle)) {
            return Some(l.clone());
        }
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

    /// Start the server and say how its boot ended: serving, or refused —
    /// with what it said on stderr before it exited.
    fn try_start(config: &Path, data: &Path) -> Result<Server, String> {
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
        let mut said = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(60);
        // `listening on` is said once the boot is done, and a boot refused
        // after the bind exits without saying it; the handshake answered on
        // it confirms the server is serving.
        let mut addr: Option<SocketAddr> = None;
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
                    return Err(said.join("\n"));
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
                    return Ok(Server { child, lines, said, addr: a });
                }
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!("the server neither served nor exited:\n{}", said.join("\n"));
            }
        }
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
    let (tag, _, sock) = logon_reply(addr, who, password);
    (tag, sock)
}

/// LOGON as `who` with `password`: the reply's tag, what it said, and the
/// connection.
fn logon_reply(addr: SocketAddr, who: &str, password: &str) -> (u8, Vec<Value>, Stream) {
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
    let (tag, said) = read_one(&mut sock);
    (tag, said, sock)
}

fn session(addr: SocketAddr, who: &str) -> Stream {
    let (tag, sock) = logon(addr, who, "pw");
    assert_eq!(tag, 0x70, "{who} logs on");
    sock
}

/// RUN + PULL, asserting success: the records.
fn ok(sock: &mut Stream, q: &str) -> Vec<Vec<Value>> {
    match run(sock, q) {
        Ok(rows) => rows,
        Err(f) => panic!("{q}: {f:?}"),
    }
}

/// RUN + PULL: the records, or the failure's fields — the session reset so
/// the next statement runs.
fn run(sock: &mut Stream, q: &str) -> Result<Vec<Vec<Value>>, Vec<Value>> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_one(sock);
    if tag != 0x70 {
        assert_eq!(read_one(sock).0, 0x7E, "PULL after a failure is IGNORED");
        sock.write_all(&msg(0x0F, vec![])).expect("reset");
        assert_eq!(read_one(sock).0, 0x70, "RESET");
        return Err(f);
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

const ROLE: &str = "rolemarker_q7x2";
const SUBJECT: &str = "subjmarker_w3k9";

/// Write a catalogue, restart, prove it was kept, and return the data files
/// that name the role or the subject.
fn arm(tag: &str, at_rest: bool) -> Vec<PathBuf> {
    let d = Scratch::new(tag);
    let config = d.config(
        "",
        &[("tad", "[7]", "[\"tenant_admin:7\"]"), (SUBJECT, "[7]", "[]"), ("sec", "[]", "[\"security_admin\"]")],
        &format!("[encryption]\nat_rest = {at_rest}\n"),
    );
    let srv = Server::start(&config, &d.data());
    let mut tad = session(srv.addr, "tad");
    ok(&mut tad, &format!("CREATE ROLE {ROLE} FOR REALM 7"));
    ok(&mut tad, &format!("GRANT READ ON REALM 7 TO {ROLE}"));
    ok(&mut tad, &format!("GRANT ROLE {ROLE} TO USER '{SUBJECT}'"));
    let (tag_before, _) = logon(srv.addr, SUBJECT, "pw");
    assert_eq!(tag_before, 0x70, "the binding lets the subject in");
    srv.kill();

    let srv = Server::start(&config, &d.data());
    let (tag_after, mut who) = logon(srv.addr, SUBJECT, "pw");
    assert_eq!(tag_after, 0x70, "the binding survived the restart");
    ok(&mut who, "MATCH (n) RETURN count(n)");
    let mut sec = session(srv.addr, "sec");
    let roles = ok(&mut sec, "SHOW ROLES");
    assert!(roles.iter().any(|r| r[0] == s(ROLE) && r[1] == Value::Int(7)), "{roles:?}");
    let privileges = ok(&mut sec, &format!("SHOW PRIVILEGES FOR ROLE {ROLE}"));
    assert_eq!(privileges.len(), 1, "the grant survived too: {privileges:?}");
    srv.kill();

    let keys = PathBuf::from(format!("{}.keys", d.data().display()));
    let mut found = holding(&[d.data(), keys.clone()], ROLE);
    found.extend(holding(&[d.data(), keys], SUBJECT));
    found
}

#[test]
fn the_catalogue_survives_a_restart_and_names_no_role_and_no_subject_on_disk() {
    let control = arm("plain", false);
    assert!(
        !control.is_empty(),
        "the control was not found — a plaintext catalogue must name its role on disk, or this \
         gate proves nothing"
    );
    let sealed = arm("sealed", true);
    assert!(sealed.is_empty(), "a sealed catalogue names a role or subject in {sealed:?}");
}

/// LOGON as `who`, whose password is `pw`: the reply's tag, and what it
/// said.
fn logon_answer(addr: SocketAddr, who: &str) -> (u8, String) {
    let (tag, said, _) = logon_reply(addr, who, "pw");
    (tag, format!("{said:?}"))
}

/// A tenant's administrators who log on over Bolt bound to no graph are
/// held to the tenant's subject limit across a restart of the shipped
/// server, as before it (L-1740, L-1615; the owner's items 47 and 48). Such
/// a session's records are the server's, and its identity is pseudonymised
/// in the server's own realm, which no limit holds; it is counted against
/// its tenant from its login. The count was rebuilt from the subject table
/// as the trail opened, and the table said nothing of which tenant an entry
/// of the server's realm was counted against: after a restart the tenant
/// held none of them, and a tenant whose identity provider mints a fresh
/// administrator for every session grew the server's realm by as many as
/// its limit again after each restart. Tested in process with the same
/// sessions and trail, and here over TLS with a socket and a new process,
/// the first stopped by a kill.
#[test]
fn an_unbound_tenant_administrator_over_bolt_is_held_to_its_tenants_limit_across_a_restart() {
    let d = Scratch::new("unbound-admins");
    let admin = |realm: u32| format!("[\"tenant_admin:{realm}\"]");
    let (one, seven) = (admin(1), admin(7));
    let config = d.config(
        "dual_control = false",
        &[("ann", "[1]", &one), ("abe", "[1]", &one), ("amy", "[1]", &one), ("bob", "[7]", &seven)],
        "[audit]\nsubjects_per_tenant = 2\n",
    );
    let srv = Server::start(&config, &d.data());
    // Realm 1's two identities, each an administrator bound to no graph.
    for who in ["ann", "abe"] {
        let (tag, said) = logon_answer(srv.addr, who);
        assert_eq!(tag, 0x70, "{who}, one of realm 1's two, could not log on: {said}");
    }
    let (tag, said) = logon_answer(srv.addr, "amy");
    assert!(
        tag == 0x7F && said.contains("realm 1's audit subject table holds 2"),
        "the fixture: a third identity of realm 1 was not refused for realm 1's limit: 0x{tag:02X} {said}"
    );
    // A pass writes the subject table after its replies, so the kill
    // waits for Bob's login, which a pass after the one that wrote Abe's
    // takes: the table on disk holds Ann and Abe before it.
    let (tag, said) = logon_answer(srv.addr, "bob");
    assert_eq!(tag, 0x70, "bob could not log on: {said}");
    srv.kill();

    // Restarted: realm 1 holds its two administrators still.
    let srv = Server::start(&config, &d.data());
    let (tag, said) = logon_answer(srv.addr, "amy");
    assert!(
        tag == 0x7F && said.contains("realm 1's audit subject table holds 2 identities"),
        "after a restart, a third identity of realm 1 was not refused for realm 1's limit: 0x{tag:02X} {said}"
    );
    // Its two still log on, and realm 7 is not held back.
    for who in ["ann", "abe", "bob"] {
        let (tag, said) = logon_answer(srv.addr, who);
        assert_eq!(tag, 0x70, "{who} could not log on after the restart: {said}");
    }
    srv.kill();
}

#[test]
fn a_server_with_no_security_administrator_mints_one_bootstrap_token_and_never_again() {
    let d = Scratch::new("bootstrap");
    let config = d.config("bootstrap_minutes = 5", &[("ops", "[]", "[]")], "");
    let mut srv = Server::start(&config, &d.data());
    // Delivered in a file beside the configuration, never on stderr (H9).
    let line = srv.wait_for("bootstrap token was minted", Duration::from_secs(30));
    let file = d.0.join("engram.bootstrap-token");
    assert!(line.contains(&file.display().to_string()), "the boot names the file: {line}");
    let token = std::fs::read_to_string(&file).expect("the token file").trim().to_string();
    assert!(token.starts_with(engram_authz::BOOTSTRAP_TOKEN_PREFIX), "a token: {token:?}");
    assert!(
        srv.said.iter().any(|l| l.contains("no security administrator exists")),
        "the boot says why: {:?}",
        srv.said
    );
    assert!(
        !srv.said.iter().any(|l| l.contains(engram_authz::BOOTSTRAP_TOKEN_PREFIX)),
        "the token reached the log: {:?}",
        srv.said
    );

    // Ops holds nothing, so it cannot even log on.
    assert_eq!(logon(srv.addr, "ops", "pw").0, 0x7F);
    let (tag, mut boot) = logon(srv.addr, engram_authz::BOOTSTRAP_PRINCIPAL, &token);
    assert_eq!(tag, 0x70, "the token opens a session over loopback");
    ok(&mut boot, "GRANT ROLE security_admin TO USER 'ops'");
    assert_eq!(
        logon(srv.addr, engram_authz::BOOTSTRAP_PRINCIPAL, &token).0,
        0x7F,
        "and only one"
    );
    let mut ops = session(srv.addr, "ops");
    ok(&mut ops, "SHOW ROLES");
    assert!(
        holding(&[d.data(), PathBuf::from(format!("{}.keys", d.data().display()))], &token).is_empty(),
        "the token is written nowhere but its file"
    );
    srv.kill();

    // With an administrator in the catalogue, the next boot mints nothing,
    // and removes the spent token's file (remediation plan L3).
    let mut srv = Server::start(&config, &d.data());
    let mut ops = session(srv.addr, "ops");
    ok(&mut ops, "SHOW ROLES");
    assert!(
        srv.next_matching("bootstrap token was minted", Duration::from_millis(500)).is_none(),
        "a second boot minted a token: {:?}",
        srv.said
    );
    assert!(!file.exists(), "a second boot left the spent token's file: {:?}", srv.said);
    srv.kill();
}

// ─── An opt-in to encryption at rest (H12) ──────────────────────────────────

const ORG: &str = "org_h12";
/// The issuer whose tokens carry it: a binding names one.
const ORG_ISSUER: &str = "https://idp.h12.example";

/// The facts the opt-in test takes back, as the policy lists them: nothing
/// grants to `readers` or `doomed`, `doomed` is no role, the subject no
/// longer holds `keepers`, and the organisation is not bound — while what
/// nobody took back is kept.
fn assert_taken_back(addr: SocketAddr, when: &str) {
    let mut sec = session(addr, "sec");
    let privileges = ok(&mut sec, "SHOW PRIVILEGES");
    let of = |role: &str| privileges.iter().filter(|r| r[0] == s(role)).cloned().collect::<Vec<_>>();
    assert!(of("readers").is_empty(), "{when}: the revoked grant is back: {privileges:?}");
    assert!(of("doomed").is_empty(), "{when}: the dropped role's grant is back: {privileges:?}");
    let kept = of("keepers");
    assert_eq!(kept.len(), 1, "{when}: the grant nobody revoked is kept: {privileges:?}");
    let Value::List(subjects) = &kept[0][6] else {
        panic!("{when}: the subjects column: {kept:?}");
    };
    assert!(
        !subjects.iter().any(|v| matches!(v, Value::Str(t) if t.contains(SUBJECT))),
        "{when}: the revoked binding is back: {kept:?}"
    );
    let roles = ok(&mut sec, "SHOW ROLES");
    assert!(!roles.iter().any(|r| r[0] == s("doomed")), "{when}: the dropped role is back: {roles:?}");
    assert!(roles.iter().any(|r| r[0] == s("readers")), "{when}: a role nobody dropped is kept: {roles:?}");
    // Refused because nothing is bound, and for no other reason: a refusal
    // of the right or of the session would pass a bare `is_err`.
    let Err(refused) = run(&mut sec, &format!("UNBIND ORG '{ORG}' ISSUER '{ORG_ISSUER}'")) else {
        panic!("{when}: the unbound organisation is bound again");
    };
    assert!(
        format!("{refused:?}").contains("is not bound"),
        "{when}: UNBIND ORG was refused for another reason: {refused:?}"
    );
}

/// Every administrative statement that takes a fact back — REVOKE, DROP
/// ROLE, REVOKE ROLE, UNBIND ORG — keeps it taken back when the facts were
/// written while the directory was plaintext and taken back after it opted
/// in to encryption at rest. The opt-in changes how the catalogue's rows are
/// keyed, from an unkeyed hash of the fact to a keyed one: a deletion that
/// addressed only the new form left the plaintext row where it was, and the
/// next boot applied it again.
#[test]
fn a_revoked_grant_stays_revoked_across_an_at_rest_opt_in_and_a_restart() {
    let d = Scratch::new("opt-in");
    let accounts = [
        ("tad", "[7]", "[\"tenant_admin:7\"]"),
        (SUBJECT, "[7]", "[]"),
        ("sec", "[]", "[\"security_admin\"]"),
        ("sue", "[]", "[\"security_admin\"]"),
    ];
    let plaintext = d.config("", &accounts, "[encryption]\nat_rest = false\n");
    let srv = Server::start(&plaintext, &d.data());
    let mut tad = session(srv.addr, "tad");
    for q in [
        "CREATE ROLE readers FOR REALM 7".to_string(),
        "GRANT READ ON REALM 7 TO readers".into(),
        "CREATE ROLE keepers FOR REALM 7".into(),
        "GRANT READ ON GRAPH 7/1 TO keepers".into(),
        format!("GRANT ROLE keepers TO USER '{SUBJECT}'"),
        "CREATE ROLE doomed FOR REALM 7".into(),
        "GRANT READ ON GRAPH 7/1 TO doomed".into(),
    ] {
        ok(&mut tad, &q);
    }
    let mut sec = session(srv.addr, "sec");
    // A binding waits for a second security administrator (M13).
    let asked = ok(&mut sec, &format!("BIND ORG '{ORG}' ISSUER '{ORG_ISSUER}' TO REALM 7"));
    let Value::Str(id) = asked[0][0].clone() else {
        panic!("a request: {asked:?}");
    };
    ok(&mut session(srv.addr, "sue"), &format!("APPROVE REQUEST '{id}'"));
    srv.kill();

    // The opt-in: the same directory, now sealed at rest. Every fact the
    // plaintext boot wrote is still there, and each is taken back.
    let sealed = d.config("", &accounts, "[encryption]\nat_rest = true\n");
    let srv = Server::start(&sealed, &d.data());
    let mut sec = session(srv.addr, "sec");
    let privileges = ok(&mut sec, "SHOW PRIVILEGES");
    for role in ["readers", "keepers", "doomed"] {
        assert!(
            privileges.iter().any(|r| r[0] == s(role)),
            "the opt-in kept {role}'s grant: {privileges:?}"
        );
    }
    let mut tad = session(srv.addr, "tad");
    ok(&mut tad, "REVOKE READ ON REALM 7 FROM readers");
    ok(&mut tad, "DROP ROLE doomed");
    ok(&mut tad, &format!("REVOKE ROLE keepers FROM USER '{SUBJECT}'"));
    ok(&mut sec, &format!("UNBIND ORG '{ORG}' ISSUER '{ORG_ISSUER}'"));
    assert_taken_back(srv.addr, "before the restart");
    srv.kill();

    let srv = Server::start(&sealed, &d.data());
    assert_taken_back(srv.addr, "after the restart");
    srv.kill();
}

/// A catalogue row as a directory that does not seal at rest keys it.
fn plaintext_put(row: &CatalogueRow) -> SystemWrite {
    let mut h = blake3::Hasher::new();
    h.update(b"engram-catalogue-v1");
    h.update(&[0]);
    h.update(&row.identity());
    SystemWrite::Put {
        kind: row.kind(),
        partition: Partition(0),
        body: h.finalize().as_bytes()[..16].to_vec(),
        value: StoredValue::Plain(row.encode()),
    }
}

/// A grant this release does not enforce, held by a catalogue written before
/// the directory opted in to encryption at rest, is a weakened default at
/// the opt-in boot — and once its remedy, a REVOKE, is taken, it is not one
/// again at the next.
#[test]
fn a_revoked_unenforced_grant_from_before_the_opt_in_is_not_a_weakened_default_again() {
    let d = Scratch::new("unenforced");
    // The catalogue of a plaintext directory whose release took the grant.
    {
        let store = Store::open_wal(&d.data().join("engram.wal")).expect("the plaintext store");
        let mut reg = NamespaceRegistry::new();
        reg.declare(AUTHZ_NS, NamespaceRole::System).expect("declare");
        let cap = reg.mint_system_write().expect("the one capability");
        let grant = Grant::new("staff", Effect::Deny, Action::Traverse, Resource::Namespace(Realm(7), Namespace(1)))
            .expect("the model takes it")
            .granted_by("local/tad");
        let rows = [
            CatalogueRow::Role {
                name: "staff".into(),
                realm: Some(Realm(7)),
            },
            CatalogueRow::Grant(grant),
        ];
        system_commit(&store, &reg, &cap, AUTHZ_NS, rows.iter().map(plaintext_put).collect())
            .expect("the rows are written");
    }
    let config = d.config(
        "",
        &[("tad", "[7]", "[\"tenant_admin:7\"]"), ("sec", "[]", "[\"security_admin\"]")],
        "[encryption]\nat_rest = true\n",
    );
    let mut srv = Server::start(&config, &d.data());
    srv.wait_for("DENY TRAVERSE on graph 7/1", Duration::from_secs(30));
    let mut tad = session(srv.addr, "tad");
    ok(&mut tad, "REVOKE DENY TRAVERSE ON GRAPH 7/1 FROM staff");
    srv.kill();

    let mut srv = Server::start(&config, &d.data());
    let mut sec = session(srv.addr, "sec");
    let left = ok(&mut sec, "SHOW PRIVILEGES FOR ROLE staff");
    assert!(left.is_empty(), "the revoked deny is back: {left:?}");
    let again = srv.next_matching("TRAVERSE", Duration::from_millis(500));
    assert!(
        again.is_none() && !srv.said.iter().any(|l| l.contains("TRAVERSE")),
        "the revoked deny is a weakened default again: {:?}",
        srv.said
    );
    srv.kill();
}

/// A directory that opts in to encryption at rest while it serves with
/// authentication off moves its catalogue under sealed keys at that boot, not
/// at the first that authenticates: a row left under its plaintext key is
/// filed under an unkeyed hash of the role and subject it names, which anyone
/// who guesses them can compute.
#[test]
fn a_sealed_boot_without_authentication_moves_the_catalogue_under_sealed_keys() {
    let d = Scratch::new("auth-off");
    let rows = [
        CatalogueRow::Role {
            name: "staff".into(),
            realm: Some(Realm(7)),
        },
        CatalogueRow::Grant(
            Grant::new("staff", Effect::Allow, Action::Read, Resource::Realm(Realm(7)))
                .expect("a grant")
                .granted_by("local/tad"),
        ),
        CatalogueRow::Binding {
            issuer: "local".into(),
            subject: SUBJECT.into(),
            role: "staff".into(),
            realm: Some(Realm(7)),
        },
    ];
    // The catalogue of a plaintext directory that once authenticated.
    {
        let store = Store::open_wal(&d.data().join("engram.wal")).expect("the plaintext store");
        let mut reg = NamespaceRegistry::new();
        reg.declare(AUTHZ_NS, NamespaceRole::System).expect("declare");
        let cap = reg.mint_system_write().expect("the one capability");
        system_commit(&store, &reg, &cap, AUTHZ_NS, rows.iter().map(plaintext_put).collect())
            .expect("the rows are written");
    }
    let config = d.config("mode = \"off\"", &[], "[encryption]\nat_rest = true\n");
    let srv = Server::start(&config, &d.data());
    // A statement answered: the boot is past all it does before it serves.
    let (tag, mut anyone) = logon(srv.addr, "anyone", "pw");
    assert_eq!(tag, 0x70, "with authentication off a LOGON is taken");
    ok(&mut anyone, "RETURN 1");
    drop(anyone);
    srv.kill();

    // Read back offline, under the keys the boot sealed with.
    let sec = SecurityConfig::parse(&std::fs::read_to_string(&config).expect("the configuration"))
        .expect("it parses");
    let ar = prepare(&sec, &d.data()).expect("the keys").at_rest.expect("sealed at rest");
    let store = Store::open_wal_with(&d.data().join("engram.wal"), Some(ar.clone())).expect("the sealed store");
    let hasher = ar.name_hasher(SYSTEM_REALM, AUTHZ_NS).expect("the catalogue's hasher");
    for row in &rows {
        let prefix = KeyPrefix {
            realm: SYSTEM_REALM,
            namespace: AUTHZ_NS,
            kind: row.kind(),
            partition: Partition(0),
        };
        let stored: Vec<Vec<u8>> = store.scan(&prefix).into_iter().map(|(k, _)| k).collect();
        assert_eq!(
            stored,
            vec![hasher.hash_bytes("engram-catalogue-v1", &row.identity()).to_vec()],
            "{row:?} is stored under its sealed key and no other"
        );
    }
}

// ─── Rows a keyless writer plants (remediation plan M20, NEW-4; D4) ─────────

/// `row`, written in the clear under the unkeyed key a plaintext directory
/// files it by, as a record of the log at `data` — after its last record, or
/// before it. The log's chain is recomputed, as anyone who can write the file
/// can: it is not keyed.
fn plant_in_the_log(data: &Path, row: &CatalogueRow, before_the_last: bool) {
    use engram_log::{CommitLog, Op, RoutingHeader, Wal};
    let path = data.join("engram.wal");
    let (anchor, entries) = Wal::read(&path).expect("read the log");
    let after = entries.iter().map(|e| e.header.commit_ts).max().unwrap_or(0);
    let SystemWrite::Put { kind, partition, body, value: StoredValue::Plain(value) } = plaintext_put(row) else {
        unreachable!("a put in the clear")
    };
    let mut payload = (body.len() as u32).to_be_bytes().to_vec();
    payload.extend_from_slice(&body);
    payload.extend_from_slice(&value);
    let planted = (
        RoutingHeader {
            realm: SYSTEM_REALM,
            namespace: AUTHZ_NS,
            kind,
            partition,
            op: Op::Put,
            commit_ts: after + 1,
            continues: false,
        },
        payload,
    );
    let mut records: Vec<_> = entries.into_iter().map(|e| (e.header, e.payload)).collect();
    if before_the_last {
        let last = records.pop().expect("a record");
        records.push(planted);
        records.push((RoutingHeader { commit_ts: after + 2, ..last.0 }, last.1));
    } else {
        records.push(planted);
    }
    std::fs::remove_file(&path).expect("remove the log");
    let mut log = CommitLog::new();
    log.seed_anchor(anchor);
    log.attach_sink(Wal::create_anchored(&path, anchor).expect("a log at the same anchor"));
    for (h, p) in records {
        log.append(h, p);
    }
    log.sync_now().expect("sync");
}

/// The integrity model's catalogue case (remediation plan D4, M20): a writer
/// who can change a sealed directory's files but holds no key plants a GRANT
/// row in the clear — after the log's end, or inside it — giving a role a
/// subject holds READ on the realm. The policy the server compiles never
/// holds it: a record after the log's last beacon is one the server never
/// acknowledged, and is dropped; one inside the log makes a beacon fail, and
/// the boot is refused by name.
#[test]
fn a_grant_row_planted_in_the_files_is_not_applied() {
    for before_the_last in [false, true] {
        let arm = if before_the_last { "inside the log" } else { "after the log's end" };
        let d = Scratch::new(if before_the_last { "planted-inside" } else { "planted-after" });
        let accounts = [("tad", "[7]", "[\"tenant_admin:7\"]"), (SUBJECT, "[7]", "[]"), ("sec", "[]", "[\"security_admin\"]")];
        let config = d.config("", &accounts, "[encryption]\nat_rest = true\n");
        let srv = Server::start(&config, &d.data());
        let mut tad = session(srv.addr, "tad");
        ok(&mut tad, "CREATE ROLE planted FOR REALM 7");
        ok(&mut tad, &format!("GRANT ROLE planted TO USER '{SUBJECT}'"));
        drop(tad);
        srv.kill();

        let grant = CatalogueRow::Grant(
            Grant::new("planted", Effect::Allow, Action::Read, Resource::Realm(Realm(7)))
                .expect("a grant")
                .granted_by("local/tad"),
        );
        plant_in_the_log(&d.data(), &grant, before_the_last);
        match Server::try_start(&config, &d.data()) {
            Err(said) => {
                assert!(said.to_lowercase().contains("beacon"), "{arm}: the boot was refused, but not by its beacon:\n{said}");
                eprintln!("[planted grant] {arm}: the boot was refused");
            }
            Ok(srv) => {
                let mut sec = session(srv.addr, "sec");
                let privileges = ok(&mut sec, "SHOW PRIVILEGES FOR ROLE planted");
                assert!(privileges.is_empty(), "{arm}: the planted grant was applied: {privileges:?}");
                srv.kill();
            }
        }
    }
}

/// Remediation plan M20 (from H12): the boot that first seals a catalogue
/// moves every row under the key a statement computes, and records that it
/// has. After that, a catalogue row under any other key — the unkeyed form a
/// plaintext directory used, here written with the keys through the store's
/// own write path, so nothing below the catalogue refuses it — is not moved
/// and applied: the boot is refused, naming it.
#[test]
fn a_catalogue_row_under_another_key_is_refused_once_the_catalogue_was_settled() {
    let d = Scratch::new("settled");
    let accounts = [("tad", "[7]", "[\"tenant_admin:7\"]"), ("sec", "[]", "[\"security_admin\"]")];
    let config = d.config("", &accounts, "[encryption]\nat_rest = true\n");
    let srv = Server::start(&config, &d.data());
    ok(&mut session(srv.addr, "tad"), "CREATE ROLE settled_role FOR REALM 7");
    srv.kill();
    {
        let sec = SecurityConfig::parse(&std::fs::read_to_string(&config).expect("the configuration"))
            .expect("it parses");
        let ar = prepare(&sec, &d.data()).expect("the keys").at_rest.expect("sealed at rest");
        let store = Store::open_wal_with(&d.data().join("engram.wal"), Some(ar)).expect("the sealed store");
        let mut reg = NamespaceRegistry::new();
        reg.declare(AUTHZ_NS, NamespaceRole::System).expect("declare");
        let cap = reg.mint_system_write().expect("the one capability");
        let grant = CatalogueRow::Grant(
            Grant::new("settled_role", Effect::Allow, Action::Read, Resource::Realm(Realm(7)))
                .expect("a grant")
                .granted_by("local/tad"),
        );
        system_commit(&store, &reg, &cap, AUTHZ_NS, vec![plaintext_put(&grant)]).expect("the row is written");
    }
    match Server::try_start(&config, &d.data()) {
        Err(said) => assert!(
            said.contains("not under the key"),
            "the boot was refused, but not for a row under another key:\n{said}"
        ),
        Ok(srv) => {
            let mut sec = session(srv.addr, "sec");
            let privileges = ok(&mut sec, "SHOW PRIVILEGES FOR ROLE settled_role");
            srv.kill();
            panic!("a settled catalogue moved a row under another key and applied it: {privileges:?}");
        }
    }
}

/// A grant the security catalogue could not read back is refused when it is
/// made (the M31 review's follow-up): the catalogue wrote a row of any
/// length, its reader refuses a string over 4,096 bytes and a list of over
/// 256 values, and a row it cannot read refuses the boot. So a tenant's
/// administrator's GRANT whose condition, label or property was longer was
/// taken, stored, and stopped the next boot — every tenant's with it. Each is
/// refused by name, nothing is written, and the next boot serves the grants
/// that were made.
#[test]
fn a_grant_the_catalogue_could_not_read_back_is_refused_when_it_is_made() {
    let d = Scratch::new("unreadable-grant");
    let accounts = [("tad", "[7]", "[\"tenant_admin:7\"]"), ("sec", "[]", "[\"security_admin\"]")];
    let config = d.config("", &accounts, "[encryption]\nat_rest = true\n");
    let srv = Server::start(&config, &d.data());
    let mut tad = session(srv.addr, "tad");
    ok(&mut tad, "CREATE ROLE analysts FOR REALM 7");
    let long = "x".repeat(5000);
    let many: Vec<String> = (0..300).map(|i| format!("'v{i}'")).collect();
    for (what, q) in [
        ("condition's value", format!("GRANT READ ON REALM 7 TO analysts WHERE attr.team = '{long}'")),
        ("condition's list", format!("GRANT READ ON REALM 7 TO analysts WHERE attr.team IN [{}]", many.join(", "))),
        ("label", format!("DENY READ ON GRAPH 7/1 NODES {} TO analysts", "L".repeat(5000))),
    ] {
        let refused = run(&mut tad, &q).expect_err(&format!("a grant whose {what} the catalogue could not read back was made"));
        let told = format!("{refused:?}");
        assert!(
            told.contains("Neo.ClientError.Statement.SemanticError") && (told.contains("4096") || told.contains("256")),
            "{what}: the refusal does not name the bound: {told}"
        );
    }
    ok(&mut tad, "GRANT READ ON REALM 7 TO analysts WHERE attr.team = 'ledger'");
    srv.kill();
    let srv = Server::try_start(&config, &d.data())
        .unwrap_or_else(|said| panic!("the boot after the refused grants was refused:\n{said}"));
    let mut sec = session(srv.addr, "sec");
    let privileges = ok(&mut sec, "SHOW PRIVILEGES FOR ROLE analysts");
    assert_eq!(privileges.len(), 1, "the grant that was made is the one kept: {privileges:?}");
    srv.kill();
}

// ─── A data directory's log is purged with its tenant (L10) ─────────────────

/// The data directory's write-ahead log, as bytes.
fn wal_bytes(data: &Path) -> Vec<u8> {
    std::fs::read(data.join("engram.wal")).expect("the data directory's log")
}

fn holds(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Every record of `realm` the data directory's log holds, as its bytes are
/// written: its routing header names the realm in the clear. Read without
/// opening the file for writing, beside the running server.
fn records_of(data: &Path, realm: u32) -> Vec<Vec<u8>> {
    let (_, entries) = engram_log::Wal::read(&data.join("engram.wal")).expect("the log reads");
    entries.into_iter().filter(|e| e.header.realm == Realm(realm)).map(|e| e.payload).collect()
}

/// A tenant's records the scan of the file's bytes looks for: each value
/// sealed under the tenant's key is an envelope no other record holds.
fn planted(data: &Path, realm: u32) -> Vec<Vec<u8>> {
    records_of(data, realm).into_iter().filter(|p| p.len() >= 48).collect()
}

/// The record beside the data directory's log that a history purge is owed,
/// until the pass that serves it has run.
fn purge_record(data: &Path) -> PathBuf {
    data.join("engram.wal.purge")
}

/// Wait, up to `within`, for the data directory's log to hold no record of
/// `realm`; say how many it still holds if it never does.
fn wait_for_no_record_of(data: &Path, realm: u32, within: Duration, after: &str) {
    let deadline = Instant::now() + within;
    while !records_of(data, realm).is_empty() {
        assert!(
            Instant::now() < deadline,
            "{} s {after}, the data directory's log still holds {} record(s) of the shredded tenant",
            within.as_secs(),
            records_of(data, realm).len()
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Alice's tenant, realm 7, with rows to shred, on a server with `flags`.
fn a_tenant_with_rows(d: &Scratch, flags: &[&str]) -> (PathBuf, Server) {
    let accounts = [("tad", "[7]", "[\"tenant_admin:7\"]"), ("alice", "[7]", "[]"), ("kate", "[]", "[\"key_admin\"]")];
    let config = d.config("dual_control = false", &accounts, "[encryption]\nat_rest = true\n");
    let srv = Server::start_with(&config, &d.data(), flags);
    let mut tad = session(srv.addr, "tad");
    for q in [
        "CREATE ROLE staff FOR REALM 7",
        "GRANT READ ON REALM 7 TO staff",
        "GRANT WRITE ON REALM 7 TO staff",
        "GRANT ROLE staff TO USER 'alice'",
    ] {
        ok(&mut tad, q);
    }
    ok(&mut session(srv.addr, "alice"), "UNWIND range(1, 20) AS i CREATE (:Secret {v: 'seven', i: i})");
    assert!(!records_of(&d.data(), 7).is_empty(), "the control: the log holds the tenant's records");
    (config, srv)
}

/// A stop before a shred's purge has run leaves the tenant's records in a
/// data directory's log, and the next start runs the purge (the lane review
/// of NEW-8+L10). Each start finishes every past shred, and that finds the
/// tenant's rows, replayed from the log, and asks for the pass: a
/// `--data-dir` start as well as a paged one. The shred here is made under a
/// maintenance tick of an hour, so its pass has not run when the server is
/// killed. The record beside the log that the purge is owed is removed
/// before the restart, as a crash between the shred's record and its
/// completion leaves none: the start finds the tenant's rows on its own.
#[test]
fn a_data_directory_log_is_purged_at_the_start_after_a_stop_cut_its_shreds_pass_short() {
    let d = Scratch::new("shred-cut-short");
    let (config, srv) = a_tenant_with_rows(&d, &["--maintenance-tick-secs", "3600"]);
    ok(&mut session(srv.addr, "kate"), "DESTROY KEYS FOR REALM 7");
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        !records_of(&d.data(), 7).is_empty(),
        "the premise: the shred's pass has not run when the server stops"
    );
    srv.kill();
    let _ = std::fs::remove_file(purge_record(&d.data()));

    let srv = Server::start(&config, &d.data());
    wait_for_no_record_of(&d.data(), 7, Duration::from_secs(60), "after the start that followed the stop");
    let deadline = Instant::now() + Duration::from_secs(30);
    while purge_record(&d.data()).exists() {
        assert!(Instant::now() < deadline, "the pass ran, and its record that a purge is owed stayed");
        std::thread::sleep(Duration::from_millis(200));
    }
    srv.kill();
}

/// A rewrite of the log that fails is tried again (the lane review of
/// NEW-8+L10): the pass that took the purge says so, the purge stays owed,
/// and a later try, after a wait that grows from one maintenance tick,
/// rewrites the log once what failed it is gone. A directory standing where
/// the rewrite writes its successor fails it here, as a full disk would.
#[test]
fn a_rewrite_of_a_data_directorys_log_that_failed_is_tried_again() {
    let d = Scratch::new("rewrite-retried");
    let (_config, mut srv) = a_tenant_with_rows(&d, &["--maintenance-tick-secs", "1"]);
    let blocker = d.data().join("engram.wal.rewriting");
    std::fs::create_dir_all(&blocker).expect("a directory where the rewrite's successor goes");
    ok(&mut session(srv.addr, "kate"), "DESTROY KEYS FOR REALM 7");
    let line = srv.wait_for("was not rewritten", Duration::from_secs(60));
    assert!(!records_of(&d.data(), 7).is_empty(), "the premise: the failed rewrite left the tenant's records: {line}");
    std::fs::remove_dir(&blocker).expect("what failed the rewrite, gone");
    wait_for_no_record_of(&d.data(), 7, Duration::from_secs(60), "after what failed the rewrite went");
    srv.kill();
}

/// A paged directory's purge whose compaction failed is tried again in this
/// process (the follow-up L-815), once a wait that grows from one maintenance
/// tick is over, as a data directory's rewrite is: it was left to the next
/// full compaction or the next start, and its record that the purge is owed
/// stayed beside the log. A directory standing where the purge's compaction
/// writes its segment fails it here, as a full disk would; once it is gone,
/// a later try runs the purge to its end and takes the record with it.
#[test]
fn a_paged_directorys_purge_whose_compaction_failed_is_tried_again() {
    let d = Scratch::new("paged-purge-retried");
    let accounts = [("tad", "[7]", "[\"tenant_admin:7\"]"), ("alice", "[7]", "[]"), ("kate", "[]", "[\"key_admin\"]")];
    let config = d.config("dual_control = false", &accounts, "[encryption]\nat_rest = true\n");
    let mut srv = Server::start_in(&config, &d.data(), "--paged-dir", &["--maintenance-tick-secs", "1"]);
    let mut tad = session(srv.addr, "tad");
    for q in [
        "CREATE ROLE staff FOR REALM 7",
        "GRANT READ ON REALM 7 TO staff",
        "GRANT WRITE ON REALM 7 TO staff",
        "GRANT ROLE staff TO USER 'alice'",
    ] {
        ok(&mut tad, q);
    }
    ok(&mut session(srv.addr, "alice"), "UNWIND range(1, 20) AS i CREATE (:Secret {v: 'seven', i: i})");
    // Where a full compaction writes its segment, for every sequence it may
    // take here.
    let blockers: Vec<PathBuf> = (0..400u64).map(|seq| d.data().join(format!("seg-{seq:020}-full.segtmp"))).collect();
    for b in &blockers {
        std::fs::create_dir_all(b).expect("a directory where the compaction writes");
    }
    ok(&mut session(srv.addr, "kate"), "DESTROY KEYS FOR REALM 7");
    srv.wait_for("(a history purge) failed", Duration::from_secs(60));
    assert!(purge_record(&d.data()).exists(), "the premise: the failed purge is owed");
    for b in &blockers {
        std::fs::remove_dir(b).expect("what failed the compaction, gone");
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    while purge_record(&d.data()).exists() {
        assert!(
            Instant::now() < deadline,
            "a minute after what failed the purge went, it was not run again: its record is still owed"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    srv.kill();
}

/// A data directory's write-ahead log is its whole history, and no
/// checkpoint cuts it. A shred's purge rewrites it (remediation plan L10):
/// once the maintenance pass the shred asks for has run, the log holds no
/// record of the shredded tenant — its values, sealed under keys destroyed,
/// and its structure, whose row keys are in the clear — while its neighbour
/// keeps its records, byte for byte, and its rows are served after a
/// restart. Before the shred, the control finds both tenants' records in the
/// file.
#[test]
fn a_data_directory_log_holds_no_record_of_a_shredded_tenant_after_its_purge() {
    let d = Scratch::new("shredded-log");
    let accounts = [
        ("tad", "[7]", "[\"tenant_admin:7\"]"),
        ("tess", "[8]", "[\"tenant_admin:8\"]"),
        ("alice", "[7]", "[]"),
        ("bob", "[8]", "[]"),
        ("kate", "[]", "[\"key_admin\"]"),
    ];
    let config = d.config(
        "dual_control = false",
        &accounts,
        "[encryption]\nat_rest = true\n\n[[namespace]]\nrealm = 8\nnamespace = 1\n",
    );
    let srv = Server::start(&config, &d.data());
    for (admin, realm, user) in [("tad", 7, "alice"), ("tess", 8, "bob")] {
        let mut a = session(srv.addr, admin);
        ok(&mut a, &format!("CREATE ROLE staff{realm} FOR REALM {realm}"));
        ok(&mut a, &format!("GRANT READ ON REALM {realm} TO staff{realm}"));
        ok(&mut a, &format!("GRANT WRITE ON REALM {realm} TO staff{realm}"));
        ok(&mut a, &format!("GRANT ROLE staff{realm} TO USER '{user}'"));
    }
    ok(&mut session(srv.addr, "alice"), "UNWIND range(1, 20) AS i CREATE (:Secret {v: 'seven', i: i})");
    ok(&mut session(srv.addr, "bob"), "UNWIND range(1, 20) AS i CREATE (:Secret {v: 'eight', i: i})");
    let shredded = planted(&d.data(), 7);
    let kept = planted(&d.data(), 8);
    assert!(!shredded.is_empty(), "the control: the log holds the tenant's sealed records before the shred");
    assert!(!kept.is_empty(), "the control: and its neighbour's");
    let before = wal_bytes(&d.data());
    assert!(shredded.iter().all(|r| holds(&before, r)), "the control: the scan finds what it looks for");

    ok(&mut session(srv.addr, "kate"), "DESTROY KEYS FOR REALM 7");
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let bytes = wal_bytes(&d.data());
        // The pass, once it has run, takes its record that the purge is owed
        // with it, so the start after it asks for nothing.
        if records_of(&d.data(), 7).is_empty()
            && !shredded.iter().any(|r| holds(&bytes, r))
            && !purge_record(&d.data()).exists()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "a minute after its shred the data directory's log still holds {} record(s) of the shredded tenant",
            records_of(&d.data(), 7).len()
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    // The neighbour keeps its records, each byte for byte: a rewrite drops
    // the versions a compaction retired, the neighbour's superseded ones
    // too, and changes none it keeps. Its rows are read after the restart.
    let after = planted(&d.data(), 8);
    assert!(!after.is_empty(), "the purge took the neighbour's records with the tenant's");
    assert!(after.iter().all(|r| kept.contains(r)), "the purge changed a record of the neighbour's");
    assert!(
        engram_log::Wal::read_history_floor(&d.data().join("engram.wal")).is_some_and(|f| f > 0),
        "the rewritten log says where its history begins"
    );
    // A write after the purge is made durable through the rewritten log.
    ok(&mut session(srv.addr, "bob"), "CREATE (:Secret {v: 'after the purge', i: 0})");
    srv.kill();

    let mut srv = Server::start(&config, &d.data());
    let mut bob = session(srv.addr, "bob");
    assert_eq!(
        ok(&mut bob, "MATCH (n:Secret) RETURN count(n), min(n.i), max(n.i)"),
        vec![vec![Value::Int(21), Value::Int(0), Value::Int(20)]],
        "the neighbour's rows after a restart"
    );
    assert!(records_of(&d.data(), 7).is_empty(), "the restart brought the shredded tenant's records back");
    assert!(
        srv.next_matching("keeps the records of", Duration::from_millis(500)).is_none(),
        "a boot still says the log keeps a shredded tenant's records: {:?}",
        srv.said
    );
    srv.kill();
}

// ─── A legal hold across a restart (remediation plan M35) ───────────────────

/// Each record the audit chain at `wal` holds now, oldest first: its sequence
/// number and the realm it is filed under, read beside the running server as
/// a verifier reads it. A read that meets the file being replaced by a
/// rotation is tried again.
fn chain_at(wal: &Path) -> Vec<(u64, u32)> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match engram_log::Wal::scan_file(wal) {
            Ok(scan) => return scan.entries.iter().map(|e| (e.seq, e.header.realm.0)).collect(),
            Err(e) => {
                assert!(Instant::now() < deadline, "the audit chain cannot be read: {e}");
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

fn realm_records(held: &[(u64, u32)], realm: u32) -> Vec<u64> {
    held.iter().filter(|(_, r)| *r == realm).map(|(seq, _)| *seq).collect()
}

fn wait_until(what: &str, within: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + within;
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen within {within:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A legal hold placed by statement survives a restart (remediation plan
/// M35): the catalogue keeps it, and the next boot hands it to the audit
/// trail before the trail's first rotation, so a server that never saw the
/// statement keeps realm 9's records past their retention, rotation after
/// rotation — until the hold is released under dual control, after which
/// the next rotation drops them as it drops any.
#[test]
fn a_legal_hold_survives_a_restart() {
    let d = Scratch::new("legal-hold");
    let audit = d.0.join("audit");
    let wal = audit.join("audit.wal");
    let config = d.config(
        "",
        &[("sec", "[]", "[\"security_admin\"]"), ("sue", "[]", "[\"security_admin\"]")],
        &format!("[audit]\ndir = '{}'\nretention_days = 0\nrotation_interval_secs = 1\n", audit.display()),
    );
    let srv = Server::start(&config, &d.data());
    let mut sec = session(srv.addr, "sec");
    ok(&mut sec, "SET LEGAL HOLD ON REALM 9");
    ok(&mut sec, "CREATE ROLE held FOR REALM 9");
    // The hold stops this server's rotation at realm 9's first record.
    wait_until("rotation reaches realm 9's first record", Duration::from_secs(30), || {
        chain_at(&wal).first().is_some_and(|(_, r)| *r == 9)
    });
    let held = realm_records(&chain_at(&wal), 9);
    assert!(!held.is_empty());
    srv.kill();

    let srv = Server::start(&config, &d.data());
    // Rotation after rotation of the new boot, every record of realm 9 the
    // hold kept is kept still.
    std::thread::sleep(Duration::from_secs(4));
    let after = chain_at(&wal);
    for seq in &held {
        assert!(
            after.iter().any(|(s, _)| s == seq),
            "record {seq} of held realm 9 was rotated away after the restart: {after:?}"
        );
    }
    let mut sec = session(srv.addr, "sec");
    let mut sue = session(srv.addr, "sue");
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(chain_at(&wal).first().map(|(seq, _)| *seq), held.first().copied(), "the hold stands");

    // Released with a second approver, its records go at the next rotation.
    let rows = ok(&mut sec, "RELEASE LEGAL HOLD ON REALM 9");
    assert_eq!(rows[0][1], s("pending"), "{rows:?}");
    let Value::Str(id) = rows[0][0].clone() else {
        panic!("a request id: {rows:?}");
    };
    let done = ok(&mut sue, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(done[0][1], s("executed"), "{done:?}");
    wait_until("rotation drops the released realm's records", Duration::from_secs(30), || {
        let now = chain_at(&wal);
        !now.iter().any(|(seq, _)| held.contains(seq)) && realm_records(&now, 9).is_empty()
    });
    srv.kill();
}

/// The events on the audit chain at `wal`, oldest first, opened under the
/// audit key of the keystore generated beside `data`, the server stopped.
fn events_at(wal: &Path, data: &Path) -> Vec<&'static str> {
    let ring = engram_server::audit::open_ring(&engram_server::at_rest::default_keys(data), None)
        .expect("the generated keystore opens");
    let cipher = engram_audit::KeyRingCipher::existing(ring).expect("the audit key is in it");
    let (_, entries, _) = engram_log::Wal::open_anchored(wal).expect("read the chain");
    entries
        .iter()
        .map(|e| engram_audit::open_entry(&cipher, e).expect("a record opens under the audit key").event.name())
        .collect()
}

/// `[audit] retention` keeps a class of records for days of its own, in
/// place of `retention_days`. With every other record kept for no days and a
/// rotation each second, the rotation drops the boot's configuration record
/// and stops at the first record of the class kept for a year — a logon's —
/// which it keeps; with no class kept, the logon's record goes with the rest.
#[test]
fn a_class_kept_for_its_own_retention_outlasts_the_trails_rotation() {
    for (retention, kept) in [("retention = { auth = 365 }\n", true), ("", false)] {
        let d = Scratch::new(if kept { "class-kept" } else { "class-not-kept" });
        let audit = d.0.join("audit");
        let wal = audit.join("audit.wal");
        let config = d.config(
            "",
            &[("sec", "[]", "[\"security_admin\"]")],
            &format!(
                "[audit]\ndir = '{}'\nretention_days = 0\n{retention}rotation_interval_secs = 1\n",
                audit.display()
            ),
        );
        let srv = Server::start(&config, &d.data());
        drop(session(srv.addr, "sec"));
        // Rotation after rotation, each a second apart.
        std::thread::sleep(Duration::from_secs(4));
        srv.kill();
        let events = events_at(&wal, &d.data());
        if kept {
            assert_eq!(
                events.first(),
                Some(&"auth_succeeded"),
                "the rotation did not stop at the first record of the class kept for a year: {events:?}"
            );
        } else {
            assert!(
                !events.contains(&"auth_succeeded") && !events.contains(&"config"),
                "a record kept for no days outlasted the rotation: {events:?}"
            );
        }
    }
}
