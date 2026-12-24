#![allow(clippy::disallowed_methods)]
//! `ERASE SUBJECT` in the shipped binary (remediation plan M35): a security
//! administrator's request, approved by a second, unlinks a subject from its
//! audit records in every realm the trail holds it in, and the claims failed
//! logins made in its name. The records stay where they were and the chain
//! still verifies; no export resolves the erased pseudonyms again, not even
//! one that reads the chain from its start after a restart; and the
//! subject's next logon is recorded under a fresh pseudonym.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_test_tls::{Stream, pki};

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let root = std::env::temp_dir().join(format!("engram-erasure-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["data", "secrets", "conf", "audit", "beacons", "export"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Scratch(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn verifier(&self, who: &str) -> String {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
            .expect("hash");
        let p = self.p(&format!("secrets/{who}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write");
        format!("'file:{}'", p.display())
    }
    /// The configuration: two security administrators, realm 7's
    /// administrator and a user of realm 7, an audit trail exporting to each
    /// file of `exports`, and realm 7 served. The server serves TLS, as a
    /// deployment does, and the test administers over it with
    /// `admin_step_up` off.
    fn config(&self, exports: &[&str]) -> PathBuf {
        let lit = |rel: &str| format!("'{}'", self.p(rel).display());
        let mut text = format!(
            "[auth]\nadmin_step_up = false\n\n{}\n[audit]\ndir = {}\nbeacons = {}\n",
            pki().tls_section(),
            lit("audit"),
            lit("beacons/beacons"),
        );
        for file in exports {
            text.push_str(&format!("[[audit.export]]\nkind = \"jsonl\"\npath = {}\n", lit(&format!("export/{file}"))));
        }
        text.push_str("\n[[namespace]]\nrealm = 7\nnamespace = 1\n");
        for (who, realms, roles) in [
            ("sec", "[]", "[\"security_admin\"]"),
            ("sue", "[]", "[\"security_admin\"]"),
            ("tad", "[7]", "[\"tenant_admin:7\"]"),
            ("alice", "[7]", "[]"),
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
    fn export(&self, file: &str) -> String {
        std::fs::read_to_string(self.p(&format!("export/{file}"))).unwrap_or_default()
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
        // `listening on` is said once the boot is done, and a boot refused
        // after the bind exits without saying it; the handshake answered on
        // it confirms the server is serving.
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut addr: Option<SocketAddr> = None;
        loop {
            match s.lines.recv_timeout(Duration::from_millis(100)) {
                Ok(l) => {
                    if l.contains("listening on") {
                        addr = Some(l.rsplit("://").next().expect("an address").trim().parse().expect("an address"));
                    }
                    s.said.push(l);
                    continue;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    panic!("the server's boot was refused:\n{}", s.said.join("\n"))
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
                    s.addr = a;
                    return s;
                }
            }
            assert!(Instant::now() < deadline, "the server neither served nor exited:\n{}", s.said.join("\n"));
        }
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

// ─── Wire ───────────────────────────────────────────────────────────────────

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

const FORBIDDEN: &str = "Neo.ClientError.Security.Forbidden";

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

/// RUN + PULL: the records, or the failure's code and message — the session
/// reset so the next statement runs.
fn run(sock: &mut Stream, q: &str) -> Result<Vec<Vec<Value>>, (String, String)> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_one(sock);
    if tag != 0x70 {
        let text = |k: &str| match f.first() {
            Some(Value::Map(m)) => match m.get(k) {
                Some(Value::Str(c)) => c.clone(),
                _ => String::new(),
            },
            _ => String::new(),
        };
        let failure = (text("code"), text("message"));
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

// ─── The export ─────────────────────────────────────────────────────────────

/// Every line of export `file` that `wanted` picks, once there are `n` of
/// them. A line the exporter is still writing is not one yet.
fn export_lines(d: &Scratch, file: &str, wanted: impl Fn(&str) -> bool, n: usize) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let text = d.export(file);
        let found: Vec<String> = text
            .lines()
            .filter(|l| l.ends_with('}') && wanted(l))
            .map(str::to_string)
            .collect();
        if found.len() >= n {
            return found;
        }
        assert!(Instant::now() < deadline, "{} of {n} wanted lines in {file}:\n{text}", found.len());
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The value of `name` in an exported line, if the line has one.
fn field_of<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let key = format!("\"{name}\":");
    let rest = &line[line.find(&key)? + key.len()..];
    let end = match rest.strip_prefix('"') {
        Some(quoted) => quoted.find('"').map_or(rest.len(), |i| i + 2),
        None => rest.find([',', '}']).unwrap_or(rest.len()),
    };
    Some(rest[..end].trim_matches('"'))
}

fn field<'a>(line: &'a str, name: &str) -> &'a str {
    field_of(line, name).unwrap_or_else(|| panic!("no {name} in {line}"))
}

fn event(l: &str, name: &str) -> bool {
    l.contains(&format!("\"event\":\"{name}\""))
}

/// Every file under `dir`, recursively.
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(files(&p));
        } else {
            out.push(p);
        }
    }
    out
}

// ─── The test ───────────────────────────────────────────────────────────────

#[test]
fn an_erasure_by_statement_pseudonymises_its_subject_and_the_chain_verifies() {
    let d = Scratch::new("statement");
    let data = d.p("data");
    let config = d.config(&["first.jsonl"]);
    let srv = Server::start(&config, &data);

    // Alice is bound to a role, logs on, reads, and a logon claiming her
    // fails: she is on the record as an actor, a grantee and a claim.
    let mut tad = session(srv.addr, "tad");
    ok(&mut tad, "CREATE ROLE readers FOR REALM 7");
    ok(&mut tad, "GRANT READ ON REALM 7 TO readers");
    ok(&mut tad, "GRANT ROLE readers TO USER 'alice'");
    let mut alice = session(srv.addr, "alice");
    ok(&mut alice, "MATCH (n) RETURN count(n)");
    let (tag, _) = logon(srv.addr, "alice", "not her password");
    assert_eq!(tag, 0x7F, "a wrong password is refused");
    let first = "first.jsonl";
    let mine = |l: &str| field_of(l, "subject") == Some("alice");
    let logon_line = export_lines(&d, first, |l| event(l, "auth_succeeded") && mine(l), 1).remove(0);
    let actor = field(&logon_line, "actor").to_string();
    let claim_line =
        export_lines(&d, first, |l| event(l, "auth_failed") && field_of(l, "claimed_subject") == Some("alice"), 1)
            .remove(0);
    let claimed = field(&claim_line, "claimed").to_string();
    let grant_line =
        export_lines(&d, first, |l| l.contains("\"command\":\"GRANT ROLE\"") && field_of(l, "grantee_subject") == Some("alice"), 1)
            .remove(0);
    assert_eq!(field(&grant_line, "grantee"), actor, "the grantee is alice's own pseudonym in realm 7");
    let earlier: BTreeSet<String> = export_lines(&d, first, |l| field_of(l, "actor") == Some(actor.as_str()), 1)
        .iter()
        .map(|l| field(l, "seq").to_string())
        .collect();

    // An erasure is a security administrator's, and nobody else's.
    let mut sec = session(srv.addr, "sec");
    let mut sue = session(srv.addr, "sue");
    for who in [&mut alice, &mut tad] {
        let (c, m) = refused(who, "ERASE SUBJECT 'alice@local'");
        assert_eq!(c, FORBIDDEN, "an erasure is a security administrator's: {m}");
    }
    // Asked by one, it waits for a second: the requester cannot approve it.
    let asked = ok(&mut sec, "ERASE SUBJECT 'alice@local'");
    assert_eq!(asked[0][1], s("pending"), "{asked:?}");
    let Value::Str(id) = asked[0][0].clone() else {
        panic!("a request id: {asked:?}");
    };
    let listed = ok(&mut sue, "SHOW REQUESTS");
    assert!(
        listed
            .iter()
            .any(|r| r[0] == s(&id) && r[1] == s("ERASE SUBJECT 'alice' ISSUER 'local'") && r[2] == s("local/sec")),
        "{listed:?}"
    );
    let (c, m) = refused(&mut sec, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(c, FORBIDDEN, "the requester cannot approve: {m}");
    // Requested, not approved: nothing is erased. The request's record is
    // exported in the pass that took it, after anything erased with it.
    export_lines(&d, first, |l| field_of(l, "op") == Some("request ERASE SUBJECT"), 1);
    let early: Vec<String> = d.export(first).lines().filter(|l| event(l, "erased")).map(str::to_string).collect();
    assert!(early.is_empty(), "the request erased before its approval: {early:?}");

    let done = ok(&mut sue, &format!("APPROVE REQUEST '{id}'"));
    assert_eq!(done[0][1], s("executed"), "{done:?}");
    // The approval says how many pseudonyms it unlinked: alice's own and
    // her claim's at least.
    assert!(
        matches!(done[0].get(2), Some(Value::Int(n)) if *n >= 2),
        "the approval does not say it unlinked alice's pseudonyms: {done:?}"
    );
    // Each pseudonym the erasure unlinked is on the record: alice's own in
    // realm 7, and the claim the failed logon made in her name.
    let erased: BTreeSet<String> = export_lines(&d, first, |l| event(l, "erased"), 2)
        .iter()
        .map(|l| field(l, "pseudonym").to_string())
        .collect();
    assert!(erased.contains(&actor) && erased.contains(&claimed), "not every pseudonym of alice's was erased: {erased:?}");
    // The request and its approval are on the record, naming no subject.
    for op in ["request ERASE SUBJECT", "approve ERASE SUBJECT"] {
        let l = export_lines(&d, first, |l| field_of(l, "op") == Some(op), 1).remove(0);
        assert_eq!(field(&l, "target"), "ERASE SUBJECT", "{op}'s record names its subject in the clear: {l}");
    }

    // Her next logon is recorded under a fresh pseudonym, unlinked to the
    // erased one.
    let mut again = session(srv.addr, "alice");
    ok(&mut again, "MATCH (n) RETURN count(n) AS after");
    let fresh_logon = export_lines(&d, first, |l| event(l, "auth_succeeded") && mine(l), 2).pop().expect("a logon");
    let fresh = field(&fresh_logon, "actor").to_string();
    assert_ne!(fresh, actor, "alice's logon after her erasure carries the erased pseudonym");
    // One more statement on the record: the pass that wrote her fresh
    // pseudonym's logon has written the subject table by the time it is
    // exported.
    ok(&mut sec, "SHOW ROLES");
    export_lines(&d, first, |l| l.contains("\"command\":\"SHOW ROLES\""), 1);
    srv.kill();

    // A restart with a second export, which reads the chain from its start:
    // every record of alice's erased pseudonym is there, and none resolves.
    let config = d.config(&["first.jsonl", "fresh.jsonl"]);
    let srv = Server::start(&config, &data);
    let mut sec = session(srv.addr, "sec");
    ok(&mut sec, "CREATE ROLE marker FOR REALM 7");
    let fresh_file = "fresh.jsonl";
    export_lines(&d, fresh_file, |l| l.contains("\"command\":\"CREATE ROLE\"") && l.contains("\"role\":\"marker\""), 1);
    let text = d.export(fresh_file);
    let of_actor: Vec<&str> = text.lines().filter(|l| field_of(l, "actor") == Some(actor.as_str())).collect();
    let kept: BTreeSet<String> = of_actor.iter().map(|l| field(l, "seq").to_string()).collect();
    assert!(earlier.is_subset(&kept), "records of the erased subject were lost: {earlier:?} of {kept:?}");
    for l in &of_actor {
        assert_eq!(field_of(l, "subject"), None, "an erased pseudonym resolves after a restart: {l}");
    }
    for l in text.lines().filter(|l| field_of(l, "grantee") == Some(actor.as_str())) {
        assert_eq!(field_of(l, "grantee_subject"), None, "an erased grantee resolves: {l}");
    }
    for l in text.lines().filter(|l| field_of(l, "claimed") == Some(claimed.as_str())) {
        assert_eq!(field_of(l, "claimed_subject"), None, "an erased claim resolves: {l}");
    }
    // Her fresh pseudonym was kept across the restart, and resolves.
    assert!(
        text.lines().any(|l| field_of(l, "actor") == Some(fresh.as_str()) && mine(l)),
        "alice's fresh pseudonym does not resolve after the restart:\n{text}"
    );
    // The trail's directory names her nowhere.
    let named: Vec<PathBuf> = files(&d.p("audit"))
        .into_iter()
        .filter(|p| std::fs::read(p).is_ok_and(|b| b.windows(5).any(|w| w == b"alice")))
        .collect();
    assert!(named.is_empty(), "the trail's directory names the subject: {named:?}");

    // And the chain verifies, as the operator's verifier reads it.
    let out = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(["audit", "verify"])
        .arg(d.p("audit"))
        .arg("--config")
        .arg(&config)
        .arg("--data-dir")
        .arg(&data)
        .output()
        .expect("run the verifier");
    let report = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{report}");
    srv.kill();
}
