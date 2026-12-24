#![allow(clippy::disallowed_methods)]
//! Audit is on by default (decision D6). A configuration with no `[audit]`
//! still keeps a trail: the chain beside the data directory, its beacons in
//! the configuration directory, sealed under the keystore a fresh install
//! generates. Turning it off is a weakened default, said at every boot and
//! refused off loopback unless the file allows it by name.
//!
//! A server these tests boot serves TLS, as a deployment does.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use engram_audit::{KeyRingCipher, open_entry};
use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_server::config::SecurityConfig;
use engram_test_tls::{Stream, pki};

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let root = std::env::temp_dir().join(format!("engram-default-trail-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("data")).expect("dir");
        std::fs::create_dir_all(root.join("conf")).expect("dir");
        Scratch(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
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
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram-server"));
        cmd.arg("127.0.0.1:0").arg("--data-dir").arg(data).arg("--config").arg(config);
        Server::spawn(cmd)
    }

    fn spawn(cmd: Command) -> Server {
        let s = Server::listening(cmd);
        // "listening on" is said once the boot is done, the audit trail open
        // with the configuration on its record (ledger L-1631), and the
        // first connection proves it serves; a server that refuses its trail
        // exits without saying it.
        if hello(s.addr).is_none() {
            let said = s.stop();
            panic!("the server never served:\n{}", said.join("\n"));
        }
        s
    }

    /// The server `cmd` starts, once it says where it listens: on every
    /// interface it names the unspecified address.
    fn listening(mut cmd: Command) -> Server {
        let mut child = cmd.stderr(Stdio::piped()).spawn().expect("spawn the server");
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
        let deadline = Instant::now() + Duration::from_secs(60);
        let line = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match s.lines.recv_timeout(left) {
                Ok(l) => {
                    s.said.push(l.clone());
                    if l.contains("listening on") {
                        break l;
                    }
                }
                Err(_) => {
                    let _ = s.child.kill();
                    panic!("the server never listened:\n{}", s.said.join("\n"));
                }
            }
        };
        s.addr = line.rsplit("://").next().expect("an address").trim().parse().expect("the address");
        s
    }

    /// Stop the server and return everything it said.
    fn stop(mut self) -> Vec<String> {
        let _ = self.child.kill();
        let _ = self.child.wait();
        while let Ok(l) = self.lines.recv_timeout(Duration::from_millis(500)) {
            self.said.push(l);
        }
        std::mem::take(&mut self.said)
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

fn read_tag(sock: &mut impl Read) -> u8 {
    try_read_tag(sock).expect("a message")
}

/// The next message's tag, or `None` when the connection ends first.
fn try_read_tag(sock: &mut impl Read) -> Option<u8> {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).ok()?;
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, .. }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return Some(tag);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).ok()?;
        payload.extend_from_slice(&chunk);
    }
}

/// A connection past its handshake and an answered HELLO, or `None` when the
/// server closes it first, as one that refuses to start does.
fn hello(addr: SocketAddr) -> Option<Stream> {
    let mut sock = engram_test_tls::stream(addr).ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(60))).ok()?;
    sock.write_all(&DRIVER_HANDSHAKE).ok()?;
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).ok()?;
    sock.write_all(&msg(0x01, vec![map(&[])])).ok()?;
    (try_read_tag(&mut sock)? == 0x70).then_some(sock)
}

fn session(addr: SocketAddr, who: &str) -> Stream {
    let mut sock = hello(addr).expect("the server answers HELLO");
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    assert_eq!(read_tag(&mut sock), 0x70, "{who} logs on");
    sock
}

/// The shipped binary over a data directory, with a configuration that says
/// nothing about audit: a denied statement is on a chain beside the data
/// directory, sealed under the keystore generated beside it, and the chain's
/// beacons are in the configuration directory.
#[test]
fn a_default_install_keeps_an_audit_trail() {
    let d = Scratch::new("on");
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.p("conf/alice.phc"), format!("{phc}\n")).expect("write");
    let text = format!(
        "[[auth.local]]\nsubject = \"alice\"\nverifier = 'file:{}'\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\n{}",
        d.p("conf/alice.phc").display(),
        pki().tls_section()
    );
    assert!(!text.contains("[audit"), "the configuration says nothing about audit");
    let config = d.p("conf/engram.toml");
    std::fs::write(&config, &text).expect("write the configuration");

    let server = Server::start(&config, &d.p("data"));
    let mut sock = session(server.addr, "alice");
    let mut b = msg(0x10, vec![Pack::Value(s("CREATE (:Secret)")), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    assert_eq!(read_tag(&mut sock), 0x7F, "a reader's write is denied");
    drop(sock);
    let said = server.stop();
    assert!(
        !said.iter().any(|l| l.contains("no audit trail is kept")),
        "a default install said it keeps no audit trail:\n{}",
        said.join("\n")
    );

    let chain = d.p("data.audit").join("audit.wal");
    assert!(
        chain.is_file(),
        "no audit chain at {} — a default install recorded nothing:\n{}",
        chain.display(),
        said.join("\n")
    );
    let beacons = engram_server::config::default_beacons(&d.p("data.audit"), Some(&config));
    assert!(
        beacons.is_file() && beacons.parent().and_then(Path::file_name) == Some("conf".as_ref()),
        "the chain's beacons are not in the configuration directory ({}):\n{}",
        beacons.display(),
        said.join("\n")
    );

    // The records are sealed under the audit key of the keystore a fresh
    // install generates beside its data directory.
    let ring = engram_server::audit::open_ring(&engram_server::at_rest::default_keys(&d.p("data")), None)
        .expect("the generated keystore opens");
    let cipher = KeyRingCipher::existing(ring).expect("the audit key is in it");
    let (_, entries, _) = engram_log::Wal::open_anchored(&chain).expect("read the chain");
    let events: Vec<&'static str> = entries
        .iter()
        .map(|e| open_entry(&cipher, e).expect("a record opens under the audit key").event.name())
        .collect();
    assert_eq!(events.first(), Some(&"config"), "the boot's configuration is the first record: {events:?}");
    assert!(events.contains(&"auth_succeeded"), "{events:?}");
    assert!(events.contains(&"denied"), "the denial is not on the trail: {events:?}");

    // The operator's verifier finds the same trail from the same
    // configuration: the beacons in its directory, the key beside the data.
    let out = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(["audit", "verify"])
        .arg(d.p("data.audit"))
        .arg("--config")
        .arg(&config)
        .output()
        .expect("run the verifier");
    let report = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{report}");
    assert!(report.contains("authenticated under the audit key"), "{report}");
}

/// `enabled = false` under `[audit]`: accepted without `[keys]`, reported as
/// a weakened default wherever the server listens, and refused off loopback
/// unless `allow_unaudited = true` — which is itself on the record, since it
/// moves the digest.
#[test]
fn turning_audit_off_is_a_reported_weakening_refused_off_loopback() {
    // TLS, so a refusal off loopback can only be the audit's.
    const TLS: &str = "[tls]\ncertificate = \"file:/etc/engram/tls/server.pem\"\n\
                       private_key = \"file:/etc/engram/tls/server.key\"\n";
    let public: SocketAddr = "0.0.0.0:7687".parse().expect("addr");
    let loopback: SocketAddr = "127.0.0.1:7687".parse().expect("addr");
    let mut on = SecurityConfig::parse(TLS).expect("parses");
    // What the binary sets: with a data directory, the trail has a place.
    on.data_dir = Some(PathBuf::from("/var/lib/engram/data"));
    assert!(on.check_bind(public).is_ok(), "an audited server serves off loopback");

    let off = SecurityConfig::parse(&format!("{TLS}\n[audit]\nenabled = false\n"))
        .expect("turning the trail off parses, and needs no [keys]");
    let reported = |cfg: &SecurityConfig, at: SocketAddr| {
        cfg.weakened(at).iter().any(|w| w.starts_with("audit.enabled = false"))
    };
    assert!(reported(&off, loopback), "{:?}", off.weakened(loopback));
    assert!(reported(&off, public), "{:?}", off.weakened(public));
    assert!(off.check_bind(loopback).is_ok(), "an unaudited server may serve loopback");
    let refused = off
        .check_bind(public)
        .expect_err("an unaudited server was allowed off loopback")
        .to_string();
    assert!(
        refused.contains("0.0.0.0:7687") && refused.contains("audit") && refused.contains("allow_unaudited"),
        "the refusal names the address, the trail and the setting that allows it: {refused}"
    );

    let allowed = SecurityConfig::parse(&format!("{TLS}\n[audit]\nenabled = false\nallow_unaudited = true\n"))
        .expect("parses");
    assert!(allowed.check_bind(public).is_ok(), "allow_unaudited allows it");
    assert!(reported(&allowed, public), "and it is still said: {:?}", allowed.weakened(public));
    assert!(
        !on.weakened(public).iter().any(|w| w.starts_with("audit")),
        "an audited configuration reports no audit weakening: {:?}",
        on.weakened(public)
    );

    let digests = [on.digest(), off.digest(), allowed.digest()];
    assert!(
        digests[0] != digests[1] && digests[1] != digests[2],
        "turning the trail off, and allowing it off loopback, move the digest: {digests:?}"
    );
}

/// `[audit] enabled = false` keeps no trail: the shipped binary over a data
/// directory serves, a denied statement is recorded nowhere — no chain is
/// made beside the data — and the boot says so as a weakened default.
#[test]
fn a_trail_turned_off_in_the_file_is_kept_nowhere() {
    let d = Scratch::new("off");
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.p("conf/alice.phc"), format!("{phc}\n")).expect("write");
    let text = format!(
        "[audit]\nenabled = false\n\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = 'file:{}'\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\n{}",
        d.p("conf/alice.phc").display(),
        pki().tls_section()
    );
    let config = d.p("conf/engram.toml");
    std::fs::write(&config, &text).expect("write the configuration");
    let server = Server::start(&config, &d.p("data"));
    let mut sock = session(server.addr, "alice");
    let mut b = msg(0x10, vec![Pack::Value(s("CREATE (:Secret)")), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    assert_eq!(read_tag(&mut sock), 0x7F, "a reader's write is denied");
    drop(sock);
    let said = server.stop();
    assert!(
        said.iter().any(|l| l.contains("WEAKENED DEFAULT: audit.enabled = false")),
        "the boot did not say it keeps no trail:\n{}",
        said.join("\n")
    );
    let chain = d.p("data.audit").join("audit.wal");
    assert!(!chain.exists(), "a trail turned off was kept at {}", chain.display());
}

/// `[audit] allow_unaudited` lets a server that keeps no trail serve off
/// loopback: the shipped binary on every interface with the trail off is
/// refused, naming the setting, and with it allowed it serves. Driven on
/// Unix only: on Windows a bind to every interface asks a developer's
/// firewall for an inbound rule.
#[test]
fn an_unaudited_server_serves_off_loopback_only_when_the_file_allows_it() {
    if !cfg!(unix) {
        return;
    }
    let d = Scratch::new("unaudited");
    for (allow, serves) in [("", false), ("allow_unaudited = true\n", true)] {
        let config = d.p("conf/engram.toml");
        std::fs::write(
            &config,
            format!("[auth]\nmode = \"off\"\nallow_off_loopback = true\n\n[audit]\nenabled = false\n{allow}\n{}", pki().tls_section()),
        )
        .expect("write the configuration");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram-server"));
        cmd.arg("0.0.0.0:0").arg("--data-dir").arg(d.p("data")).arg("--config").arg(&config);
        if serves {
            // Served on every interface, and reached on loopback.
            let server = Server::listening(cmd);
            let served = hello(SocketAddr::from(([127, 0, 0, 1], server.addr.port()))).is_some();
            let said = server.stop();
            assert!(served, "an unaudited server allowed off loopback did not serve:\n{}", said.join("\n"));
        } else {
            let out = cmd.stdin(Stdio::null()).output().expect("run the server");
            let told = String::from_utf8_lossy(&out.stderr).to_string();
            assert!(!out.status.success(), "an unaudited server served off loopback unallowed:\n{told}");
            assert!(told.contains("allow_unaudited"), "the refusal does not name the setting that allows it:\n{told}");
        }
    }
}

/// The default beacons are in the configuration directory, which is often
/// mounted read-only. A beacon file the server cannot write refuses the boot
/// naming the beacons — not the chain, which is never created over beacons
/// it could not publish.
#[test]
fn a_beacon_file_that_cannot_be_written_refuses_the_boot_by_name() {
    let d = Scratch::new("beacons");
    let lit = |rel: &str| format!("'{}'", d.p(rel).display());
    let sec = SecurityConfig::parse(&format!(
        "[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\ndir = {}\nbeacons = {}\n",
        lit("conf/keystore"),
        lit("conf/unlock"),
        lit("audit"),
        lit("no-such-directory/beacons"),
    ))
    .expect("parses");
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the keystore");
    let place = sec.audit_place().expect("the trail has a place");
    let boot = engram_server::audit::BootReport {
        source: "test".into(),
        digest: sec.digest(),
        weakened: Vec::new(),
    };
    let refused = match engram_server::audit::start(&sec.audit, &place, ring, boot) {
        Ok(_) => panic!("the trail started over beacons it cannot write"),
        Err(e) => e,
    };
    assert!(
        refused.contains("audit beacons") && refused.contains("no-such-directory") && refused.contains("cannot be written"),
        "the refusal names the beacons: {refused}"
    );
    assert!(!d.p("audit/audit.wal").exists(), "a chain was created over beacons it cannot publish");
}

/// A server with no data directory and no `[audit] dir` — in memory — has
/// nowhere to keep a trail. That is a server with its trail off by another
/// name: said at every boot, and refused off loopback unless the file allows
/// it by name, exactly as `enabled = false` is.
#[test]
fn a_server_with_nowhere_to_keep_its_trail_is_refused_off_loopback() {
    const TLS: &str = "[tls]\ncertificate = \"file:/etc/engram/tls/server.pem\"\n\
                       private_key = \"file:/etc/engram/tls/server.key\"\n";
    let public: SocketAddr = "0.0.0.0:7687".parse().expect("addr");
    let loopback: SocketAddr = "127.0.0.1:7687".parse().expect("addr");
    let in_memory = SecurityConfig::parse(TLS).expect("parses");
    assert!(in_memory.audit_place().is_none(), "an in-memory server has a place for its trail");
    let reported = |cfg: &SecurityConfig, at: SocketAddr| {
        cfg.weakened(at).iter().any(|w| w.starts_with("audit: no audit trail is kept"))
    };
    assert!(reported(&in_memory, loopback), "{:?}", in_memory.weakened(loopback));
    assert!(in_memory.check_bind(loopback).is_ok(), "an in-memory server may serve loopback");
    let refused = in_memory
        .check_bind(public)
        .expect_err("an in-memory server, keeping no trail, was allowed off loopback")
        .to_string();
    assert!(
        refused.contains("0.0.0.0:7687")
            && refused.contains("no audit trail")
            && refused.contains("data directory")
            && refused.contains("allow_unaudited"),
        "the refusal names the address, the missing trail, where one would go and the setting \
         that allows it: {refused}"
    );

    let allowed = SecurityConfig::parse(&format!("{TLS}\n[audit]\nallow_unaudited = true\n")).expect("parses");
    assert!(allowed.check_bind(public).is_ok(), "allow_unaudited allows it");
    assert!(reported(&allowed, public), "and it is still said: {:?}", allowed.weakened(public));

    // A trail with a place serves off loopback: beside a data directory, or
    // where `[audit] dir` says.
    let mut served = SecurityConfig::parse(TLS).expect("parses");
    served.data_dir = Some(PathBuf::from("/var/lib/engram/data"));
    assert!(served.check_bind(public).is_ok(), "a server over a data directory serves off loopback");
    let placed = SecurityConfig::parse(&format!(
        "{TLS}\n[keys]\nkeystore = '/etc/engram/keystore'\nunlock_file = '/etc/engram/unlock'\n\
         [audit]\ndir = '/var/lib/engram/audit'\n"
    ))
    .expect("parses");
    assert!(placed.check_bind(public).is_ok(), "an [audit] dir serves off loopback");
}

/// Two data directories of one name — `/srv/a/data`, `/srv/b/data` — served
/// with one configuration file keep their beacons apart: the second server's
/// new chain never meets the first one's beacons, and neither can take the
/// other down.
#[test]
fn two_data_directories_of_one_name_sharing_a_configuration_keep_their_own_beacons() {
    let d = Scratch::new("shared");
    let config = d.p("conf/engram.toml");
    std::fs::write(&config, pki().unauthenticated_config()).expect("write the configuration");

    Server::start(&config, &d.p("a/data")).stop();
    Server::start(&config, &d.p("b/data")).stop();
    // The first server boots again over its own chain and its own beacons.
    // A killed server leaves its data directory's lock behind where the
    // platform cannot prove it gone, and an operator removes it.
    let _ = std::fs::remove_file(d.p("a/data/LOCK"));
    Server::start(&config, &d.p("a/data")).stop();

    let a_beacons = engram_server::config::default_beacons(&d.p("a/data.audit"), Some(&config));
    let b_beacons = engram_server::config::default_beacons(&d.p("b/data.audit"), Some(&config));
    assert_ne!(a_beacons, b_beacons, "two chains share one beacon file");
    for b in [&a_beacons, &b_beacons] {
        assert!(b.is_file(), "no beacons at {}", b.display());
        assert_eq!(
            b.parent().and_then(Path::file_name),
            Some("conf".as_ref()),
            "{} is not in the configuration directory",
            b.display()
        );
    }
}

/// `audit quarantine` without `--config` takes the built-in defaults, whose
/// beacons are beside the chain. A server started WITH a configuration file
/// keeps them in that file's directory, so there the command finds none — and
/// a chain that stands under its real beacons must not be set aside on the
/// strength of a guess. It refuses, naming where it looked.
#[test]
fn quarantine_without_the_configuration_refuses_a_trail_whose_beacons_it_cannot_find() {
    let d = Scratch::new("guess");
    let config = d.p("conf/engram.toml");
    std::fs::write(&config, pki().unauthenticated_config()).expect("write the configuration");
    Server::start(&config, &d.p("data")).stop();
    let wal = d.p("data.audit").join("audit.wal");
    let chain = std::fs::read(&wal).expect("the chain");

    let out = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(["audit", "quarantine"])
        .arg(d.p("data.audit"))
        .output()
        .expect("run the quarantine");
    let report = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "a chain that stands was quarantined:\n{report}");
    assert!(
        report.contains("data.audit.beacons") && report.contains("--config"),
        "the refusal names where it looked and the way on: {report}"
    );
    assert_eq!(std::fs::read(&wal).expect("the chain"), chain, "the refused quarantine changed the chain");
    let aside: Vec<_> = std::fs::read_dir(d.p("data.audit"))
        .expect("dir")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains("quarantined"))
        .collect();
    assert!(aside.is_empty(), "the chain was set aside: {aside:?}");

    // With the configuration it booted with, the chain stands.
    let out = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(["audit", "verify"])
        .arg(d.p("data.audit"))
        .arg("--config")
        .arg(&config)
        .output()
        .expect("run the verifier");
    let report = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{report}");
}

/// A server started without `--config` keeps its trail in the built-in
/// places: the chain beside the data directory, its beacons beside the chain,
/// its key in the keystore generated beside the data. `audit verify DIR`,
/// run as that server's refusal says to, checks the chain against those
/// beacons — so a chain the boot refuses as cut short does not stand for
/// the verifier either.
#[test]
fn verify_without_a_configuration_checks_a_default_trail_against_its_beacons() {
    use engram_server::audit;
    let d = Scratch::new("noconf");
    let data = d.p("data");
    let sec = SecurityConfig {
        data_dir: Some(data.clone()),
        ..SecurityConfig::default()
    };
    let place = sec.audit_place().expect("a trail beside the data directory");
    // As the boot does: the generated keystore's directory first.
    std::fs::create_dir_all(d.p("data.keys")).expect("dir");
    let start = || {
        let ring = audit::open_ring(&engram_server::at_rest::default_keys(&data), Some(&data))?;
        let boot = audit::BootReport {
            source: "built-in secure defaults".into(),
            digest: sec.digest(),
            weakened: Vec::new(),
        };
        audit::start(&sec.audit, &place, ring, boot)
    };
    let a = start().expect("boot");
    for i in 0..3 {
        a.durable(
            engram_key::Realm(3),
            None,
            Some(i),
            engram_audit::AuditEvent::tls_refused(),
            Duration::from_secs(5),
        )
        .expect("durable");
    }
    a.close();
    let wal = d.p("data.audit").join("audit.wal");
    let (anchor, entries, _) = engram_log::Wal::open_anchored(&wal).expect("read the chain");
    // The configuration record; the system realm's stable key, which the
    // ring made and unwrapped as it opened over the data directory, before
    // the trail, and told the trail of once it opened, as of every key it
    // makes or unwraps; and three more.
    assert_eq!(entries.len(), 6, "the configuration record, the two key records and three more");
    {
        let (_, _, mut w) = engram_log::Wal::open_anchored(&wal).expect("open");
        w.rotate(anchor, &entries[..entries.len() - 2]).expect("cut the last two records");
    }
    let refused = match start() {
        Ok(_) => panic!("booted over a chain cut after its last beacon"),
        Err(e) => e,
    };
    assert!(refused.contains("truncated"), "{refused}");

    let out = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(["audit", "verify"])
        .arg(d.p("data.audit"))
        .output()
        .expect("run the verifier");
    let report = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "a chain the boot refused stands for the verifier:\n{report}");
    assert!(report.contains("TRUNCATED") && report.contains("does NOT stand"), "{report}");
    assert!(
        !refused.contains("--config") && !report.contains("--config FILE"),
        "a server started without a configuration file is told to give one:\n{refused}\n{report}"
    );
    assert!(
        refused.contains(&format!("--beacons {}", place.beacons.display())),
        "the refusal's quarantine does not name the beacons it would judge by: {refused}"
    );
}

/// A data directory that held plaintext before it was served here, and is
/// not encrypted at rest, is audited too: with no `[keys]`, the audit key is
/// in a keystore generated beside the data directory, which the boot says,
/// and the operator's verifier authenticates the trail under it.
#[test]
fn a_plaintext_data_directory_keeps_an_audit_trail_under_a_generated_keystore() {
    let d = Scratch::new("plain");
    let config = d.p("conf/engram.toml");
    std::fs::write(&config, format!("{}\n[encryption]\nat_rest = false\n", pki().unauthenticated_config()))
        .expect("write the configuration");
    let said = Server::start(&config, &d.p("data")).stop();
    assert!(
        said.iter().any(|l| l.contains(
            "keys: no [keys] configured — the audit trail is sealed under a keystore generated beside the data"
        )),
        "the boot did not say where the audit key came from:\n{}",
        said.join("\n")
    );
    assert!(d.p("data.keys").join("keystore").is_file(), "no keystore beside the data:\n{}", said.join("\n"));
    let chain = d.p("data.audit").join("audit.wal");
    assert!(chain.is_file(), "no audit chain:\n{}", said.join("\n"));

    let ring = engram_server::audit::open_ring(&engram_server::at_rest::default_keys(&d.p("data")), None)
        .expect("the generated keystore opens");
    let cipher = KeyRingCipher::existing(ring).expect("the audit key is in it");
    let (_, entries, _) = engram_log::Wal::open_anchored(&chain).expect("read the chain");
    assert!(!entries.is_empty(), "the chain is empty");
    for e in &entries {
        open_entry(&cipher, e).expect("a record opens under the audit key");
    }

    let out = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(["audit", "verify"])
        .arg(d.p("data.audit"))
        .arg("--config")
        .arg(&config)
        .output()
        .expect("run the verifier");
    let report = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{report}");
    assert!(report.contains("authenticated under the audit key"), "{report}");
}

/// A data directory named by `.` has a name of its own — the directory's —
/// and its trail and generated keystore are kept beside it under that name,
/// never inside it: a copy of the data directory carries neither.
#[test]
fn a_data_directory_given_as_dot_keeps_its_trail_and_keys_outside_it() {
    let d = Scratch::new("dot");
    let config = d.p("conf/engram.toml");
    std::fs::write(&config, pki().unauthenticated_config()).expect("write the configuration");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram-server"));
    cmd.current_dir(d.p("data"))
        .arg("127.0.0.1:0")
        .arg("--data-dir")
        .arg(".")
        .arg("--config")
        .arg(&config);
    let said = Server::spawn(cmd).stop();
    let inside: Vec<String> = std::fs::read_dir(d.p("data"))
        .expect("dir")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".audit") || n.ends_with(".keys"))
        .collect();
    assert!(
        inside.is_empty(),
        "the trail or the keys are inside the data directory: {inside:?}\n{}",
        said.join("\n")
    );
    assert!(d.p("data.audit").join("audit.wal").is_file(), "no chain beside the data:\n{}", said.join("\n"));
    assert!(d.p("data.keys").join("keystore").is_file(), "no keystore beside the data:\n{}", said.join("\n"));

    // The same for `..`, and for a path ending in either, without a server.
    let here = std::env::current_dir().expect("cwd");
    let up = here.parent().expect("a parent");
    for (given, not_under) in [(".", here.as_path()), ("..", up), ("x/..", here.as_path())] {
        let chain = engram_server::config::default_audit_dir(Path::new(given));
        let keys = engram_server::at_rest::default_keys(Path::new(given)).keystore;
        assert!(!chain.starts_with(not_under), "{given}: the chain {} is inside it", chain.display());
        assert!(!keys.starts_with(not_under), "{given}: the keystore {} is inside it", keys.display());
    }
}

/// A filesystem root has no directory beside it for its keystore and its
/// trail, which are kept outside the data directory: refused by name.
#[test]
fn a_filesystem_root_is_refused_as_a_data_directory() {
    let loopback: SocketAddr = "127.0.0.1:7687".parse().expect("addr");
    let root = std::env::current_dir().expect("cwd").ancestors().last().expect("a root").to_path_buf();
    let sec = SecurityConfig {
        data_dir: Some(root.clone()),
        ..SecurityConfig::default()
    };
    let refused = sec
        .check_bind(loopback)
        .expect_err("a filesystem root was accepted as a data directory")
        .to_string();
    assert!(
        refused.contains(&root.display().to_string()) && refused.contains("root"),
        "the refusal names the directory and why: {refused}"
    );
}

/// The `weakened` list of the configuration record a boot wrote first on the
/// chain beside `data`, opened under the audit key of the keystore generated
/// beside it.
fn recorded_weakenings(data: &Path) -> Vec<String> {
    let ring = engram_server::audit::open_ring(&engram_server::at_rest::default_keys(data), None)
        .expect("the generated keystore opens");
    let cipher = KeyRingCipher::existing(ring).expect("the audit key is in it");
    let chain = data.with_file_name("data.audit").join("audit.wal");
    let (_, entries, _) = engram_log::Wal::open_anchored(&chain).expect("read the chain");
    entries
        .iter()
        .find_map(|e| match open_entry(&cipher, e).expect("a record opens under the audit key").event {
            engram_audit::AuditEvent::Config { weakened, .. } => Some(weakened),
            _ => None,
        })
        .expect("the boot's configuration record")
}

/// A fresh data directory with no `[keys]` is encrypted at rest under a
/// keystore generated beside it, whose unlock file shares the data's
/// filesystem. The boot says so as a weakened default, and the
/// configuration's audit record names it too (remediation plan M33): what an
/// operator was told at boot, an auditor reads on the chain.
#[test]
fn a_keystore_generated_for_encryption_at_rest_is_on_the_configuration_record() {
    const LINE: &str =
        "keys: no [keys] configured — the data is encrypted at rest under a keystore generated beside it";
    let d = Scratch::new("at-rest-keys");
    let config = d.p("conf/engram.toml");
    std::fs::write(&config, pki().unauthenticated_config()).expect("write the configuration");
    let said = Server::start(&config, &d.p("data")).stop();
    assert!(
        said.iter().any(|l| l.contains("WEAKENED DEFAULT") && l.contains(LINE)),
        "the boot did not say the keystore was generated beside the data:\n{}",
        said.join("\n")
    );
    let weakened = recorded_weakenings(&d.p("data"));
    assert!(
        weakened.iter().any(|w| w.starts_with(LINE)),
        "the configuration's record does not name the keystore generated for encryption at rest: {weakened:#?}"
    );
}

/// A data directory served with encryption at rest off, and no `[keys]`,
/// still keeps an audit trail, sealed under a keystore generated beside the
/// data for the trail alone. That keystore's unlock file shares the data's
/// filesystem: a weakened default, said at boot and named on the
/// configuration's audit record (remediation plan M33).
#[test]
fn a_keystore_generated_only_for_the_audit_trail_is_on_the_configuration_record() {
    const LINE: &str =
        "keys: no [keys] configured — the audit trail is sealed under a keystore generated beside the data";
    let d = Scratch::new("audit-keys");
    let config = d.p("conf/engram.toml");
    std::fs::write(&config, format!("{}\n[encryption]\nat_rest = false\n", pki().unauthenticated_config()))
        .expect("write the configuration");
    let said = Server::start(&config, &d.p("data")).stop();
    assert!(
        said.iter().any(|l| l.contains("WEAKENED DEFAULT") && l.contains(LINE)),
        "the boot did not say where the audit key came from:\n{}",
        said.join("\n")
    );
    let weakened = recorded_weakenings(&d.p("data"));
    assert!(
        weakened.iter().any(|w| w.starts_with(LINE)),
        "the configuration's record does not name the keystore generated for the audit trail: {weakened:#?}"
    );
}
