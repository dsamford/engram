#![allow(clippy::disallowed_methods)]
//! Connection caps per realm and per principal (remediation plan M41, gate
//! G4). `--max-connections` bounds the process, and nothing bounded one
//! authenticated tenant inside it: one tenant's sessions could take every
//! slot, and every other tenant's connection was then closed at accept. A
//! realm now holds at most half the slots while the server serves more than
//! one realm, and one principal at most sixty-four; a LOGON past either is
//! refused by name with a transient error, and the connection it would have
//! held goes back.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Refused, Stream, pki};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A directory of verifier files, removed on drop.
struct Secrets(PathBuf);

impl Secrets {
    fn new() -> Secrets {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-m41-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Secrets(d)
    }

    fn verifier(&self, name: &str) -> String {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
        let p = self.0.join(format!("{name}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write");
        format!("file:{}", p.display()).replace('\\', "/")
    }
}

impl Drop for Secrets {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Realm 1 (the default coordinate) and realm 2, each with readers, served
/// over TLS as a deployment is.
fn config(secrets: &Secrets) -> SecurityConfig {
    config_limited(secrets, "")
}

/// [`config`], with `limits` as its `[limits]` section.
fn config_limited(secrets: &Secrets, limits: &str) -> SecurityConfig {
    let mut text = format!(
        "{}\n\
         [limits]\n{limits}\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:2\"\n\
         [[namespace]]\nrealm = 2\nnamespace = 1\n",
        pki().tls_section()
    );
    for (who, realm) in [("alice", 1), ("wendy", 1), ("bob", 2)] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = \"{}\"\nrealms = [{realm}]\nroles = [\"reader\"]\n",
            secrets.verifier(who)
        ));
    }
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

/// Realm 1, the default coordinate, beside a shared namespace in the system
/// realm, with realm 2 served only once a statement declares it, and `sam`,
/// the server's administrator, to declare it. Every tenant's statements are
/// held to a realm-wide rate of one a second, two at once, once there are
/// two tenants. The server serves TLS, as a deployment does, and `sam`
/// declares the realm over it with `admin_step_up` off.
fn config_declaring(secrets: &Secrets) -> SecurityConfig {
    let dir = |d: &str| {
        let p = secrets.0.join(d);
        std::fs::create_dir_all(&p).expect("dir");
        p
    };
    let (conf, audit) = (dir("conf"), dir("audit"));
    let mut text = format!(
        "[auth]\nadmin_step_up = false\n\n\
         {}\n\
         [keys]\nkeystore = '{}'\nunlock_file = '{}'\n\n\
         [audit]\ndir = '{}'\nbeacons = '{}'\n\n\
         [limits]\nrealm_statements_per_second = 1\nrealm_statement_burst = 2\n\n\
         [[namespace]]\nrealm = 0\nnamespace = 5\nrole = \"system\"\n\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:2\"\n",
        pki().tls_section(),
        conf.join("keystore").display(),
        conf.join("unlock").display(),
        audit.display(),
        dir("beacons").join("beacons").display(),
    );
    for (who, realms, roles) in [
        ("alice", "[1]", "[\"reader\"]"),
        ("bob", "[2]", "[\"reader\"]"),
        ("sam", "[]", "[\"server_admin\"]"),
    ] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = \"{}\"\nrealms = {realms}\nroles = {roles}\n",
            secrets.verifier(who)
        ));
    }
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

fn serve(security: SecurityConfig, max_connections: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(security)),
        read_timeout: Some(Duration::from_secs(20)),
        max_connections,
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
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
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

/// The next message: its tag and its first field as a map; `None` when the
/// connection closed first.
fn read_one(sock: &mut Stream) -> Option<(u8, std::collections::BTreeMap<String, Value>)> {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).ok()?;
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            let m = match fields.into_iter().next().map(|f| f.into_value()) {
                Some(Ok(Value::Map(m))) => m,
                _ => Default::default(),
            };
            return Some((tag, m));
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).ok()?;
        payload.extend_from_slice(&chunk);
    }
}

/// How a LOGON as `who` on a new connection was answered: the connection,
/// when it succeeded, or the failure's code and message. A connection the
/// server refuses at accept — every one of `--max-connections` counted open —
/// is refused at its HELLO, before any LOGON, and is reported as closed, as
/// one that ended unanswered is.
fn log_on(addr: SocketAddr, who: &str) -> Result<Stream, (String, String)> {
    let closed = || (CLOSED.to_string(), format!("{who}'s connection was closed before it was answered"));
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        match engram_test_tls::handshake(addr, pki().client_config()) {
            Ok(s) => break s,
            Err(refusal) if matches!(refusal.kind, Refused::Closed) => return Err(closed()),
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).map_err(|_| closed())?;
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).map_err(|_| closed())?;
    sock.write_all(&msg(0x01, vec![map(&[])])).map_err(|_| closed())?;
    match read_one(&mut sock) {
        Some((0x70, _)) => {}
        _ => return Err(closed()),
    }
    log_on_to(&mut sock, who)?;
    Ok(sock)
}

/// A LOGON as `who` on `sock`, a connection past HELLO or logged off: `Ok`
/// when it succeeded, or the failure's code and message.
fn log_on_to(sock: &mut Stream, who: &str) -> Result<(), (String, String)> {
    let closed = || (CLOSED.to_string(), format!("{who}'s connection was closed before it was answered"));
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .map_err(|_| closed())?;
    match read_one(sock) {
        Some((0x70, _)) => Ok(()),
        Some((_, m)) => {
            let text = |k: &str| match m.get(k) {
                Some(Value::Str(v)) => v.clone(),
                other => format!("{other:?}"),
            };
            Err((text("code"), text("message")))
        }
        None => Err(closed()),
    }
}

/// LOGOFF on `sock`, answered.
fn log_off(sock: &mut Stream) {
    sock.write_all(&msg(0x6B, vec![])).expect("logoff");
    assert!(matches!(read_one(sock), Some((0x70, _))), "LOGOFF was not answered with SUCCESS");
}

/// [`log_on`], retried while the connection is closed before it is answered
/// — at accept, every one of `--max-connections` still counted open — and,
/// when `capped`, while it is refused at a connection cap: a connection the
/// test closed is free once its reader has seen it close, which is soon but
/// not at once. Never past ten seconds.
fn log_on_patiently(addr: SocketAddr, who: &str, capped: bool) -> Result<Stream, (String, String)> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match log_on(addr, who) {
            Err((code, _)) if (code == CLOSED || (capped && code == CONNECTION_LIMIT)) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            other => return other,
        }
    }
}

/// RUN `query` and PULL everything: `Ok` once the PULL succeeds, or the
/// failure's code and message, the session RESET after it.
fn run(sock: &mut Stream, query: &str) -> Result<(), (String, String)> {
    let mut bytes = msg(0x10, vec![Pack::Value(s(query)), map(&[]), map(&[])]);
    bytes.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&bytes).expect("run");
    match read_one(sock).expect("the RUN's answer") {
        (0x7F, m) => {
            let text = |k: &str| match m.get(k) {
                Some(Value::Str(v)) => v.clone(),
                other => format!("{other:?}"),
            };
            assert!(matches!(read_one(sock), Some((0x7E, _))), "the PULL behind a failed RUN is IGNORED");
            sock.write_all(&msg(0x0F, vec![])).expect("reset");
            assert!(matches!(read_one(sock), Some((0x70, _))), "RESET");
            Err((text("code"), text("message")))
        }
        (0x70, _) => loop {
            match read_one(sock).expect("the PULL's answer") {
                (0x71, _) => {}
                (0x70, _) => return Ok(()),
                (tag, m) => panic!("{query}: 0x{tag:02X} {m:?}"),
            }
        },
        (tag, m) => panic!("{query}: 0x{tag:02X} {m:?}"),
    }
}

const CONNECTION_LIMIT: &str = "Neo.TransientError.General.ConnectionLimitExceeded";

/// What [`log_on`] reports for a connection closed before it was answered.
const CLOSED: &str = "(none)";

/// Eight connection slots and two realms: realm 1 holds four of them and no
/// more, so realm 2 always has the rest.
#[test]
fn one_realm_cannot_hold_every_connection_slot() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets), 8);
    let mut held: Vec<Stream> = (0..4)
        .map(|i| log_on(addr, "alice").unwrap_or_else(|e| panic!("alice's session {i}: {e:?}")))
        .collect();
    // Another of realm 1's principals is held to the same share.
    for who in ["alice", "wendy"] {
        match log_on(addr, who) {
            Ok(_) => panic!(
                "{who}'s LOGON was accepted with realm 1 holding half of the eight connection slots: one realm \
                 may take every slot, and the next tenant's connection is closed at accept"
            ),
            Err((code, message)) => {
                assert_eq!(code, CONNECTION_LIMIT, "{who}: {message}");
                assert!(message.contains("realm"), "the refusal does not name the realm's cap: {message}");
            }
        }
    }
    // Realm 2 logs on, as many times as the slots left allow — once the
    // server has seen the two refused connections close.
    let bobs: Vec<Stream> = (0..4)
        .map(|i| log_on_patiently(addr, "bob", false).unwrap_or_else(|e| panic!("realm 2 was refused session {i}: {e:?}")))
        .collect();
    // A session of realm 1 that ends gives its place back.
    drop(held.pop());
    match log_on_patiently(addr, "wendy", true) {
        Ok(s) => held.push(s),
        Err(e) => panic!("a closed session of realm 1 did not give its place back: {e:?}"),
    }
    drop(bobs);
}

/// `[limits] realm_connection_percent` is the share of the connection slots
/// one realm may hold while the server serves more than one: at a quarter of
/// eight, realm 1 holds two, and its third LOGON is refused by name where at
/// the default half it would hold four. Realm 2 still logs on.
#[test]
fn a_realms_share_of_the_connections_is_the_percentage_the_file_sets() {
    let secrets = Secrets::new();
    let addr = serve(config_limited(&secrets, "realm_connection_percent = 25"), 8);
    let held: Vec<Stream> = (0..2)
        .map(|i| log_on(addr, "alice").unwrap_or_else(|e| panic!("alice's session {i}: {e:?}")))
        .collect();
    match log_on(addr, "wendy") {
        Ok(_) => panic!("a third LOGON of realm 1 was accepted with its share a quarter of eight slots"),
        Err((code, message)) => {
            assert_eq!(code, CONNECTION_LIMIT, "{message}");
            assert!(message.contains("realm"), "the refusal does not name the realm's cap: {message}");
        }
    }
    let bob = log_on_patiently(addr, "bob", false).unwrap_or_else(|e| panic!("realm 2 was refused: {e:?}"));
    drop((held, bob));
}

/// A logged-off connection still counts against its realm's share
/// (remediation plan M41). It is open, and is held for the principal and the
/// realm that logged it on until it logs on again or closes. It once gave
/// its place back at LOGOFF and was counted by nothing after — no cap, and
/// no login deadline, since it had authenticated — so a realm that logged
/// on, logged off and opened the next connection, over and over, held every
/// slot again, and the next tenant's connection was closed at accept.
#[test]
fn a_logged_off_connection_still_counts_against_its_realms_share() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets), 8);
    let mut off: Vec<Stream> = (0..4)
        .map(|i| {
            let mut sock = log_on(addr, "alice").unwrap_or_else(|e| panic!("alice's session {i}: {e:?}"));
            log_off(&mut sock);
            sock
        })
        .collect();
    match log_on(addr, "wendy") {
        Ok(_) => panic!(
            "wendy's LOGON was accepted with realm 1's four logged-off connections open: logging off gave the realm's share back, and one realm may take every slot"
        ),
        Err((code, message)) => {
            assert_eq!(code, CONNECTION_LIMIT, "{message}");
            assert!(message.contains("realm"), "the refusal does not name the realm's cap: {message}");
        }
    }
    let bobs: Vec<Stream> = (0..4)
        .map(|i| log_on_patiently(addr, "bob", false).unwrap_or_else(|e| panic!("realm 2 was refused session {i}: {e:?}")))
        .collect();
    // A logged-off connection logs on again in the place it holds.
    log_on_to(&mut off[0], "alice").unwrap_or_else(|e| panic!("alice was refused her own logged-off connection: {e:?}"));
    drop((off, bobs));
}

/// One principal holds at most sixty-four connections, whatever its realm's
/// share leaves: its sixty-fifth LOGON is refused, by name, and another
/// principal of its realm still logs on.
#[test]
fn one_principal_holds_at_most_sixty_four_connections() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets), 512);
    let held: Vec<Stream> = (0..64)
        .map(|i| log_on(addr, "alice").unwrap_or_else(|e| panic!("alice's session {i}: {e:?}")))
        .collect();
    match log_on(addr, "alice") {
        Ok(_) => panic!("alice's sixty-fifth connection was accepted"),
        Err((code, message)) => {
            assert_eq!(code, CONNECTION_LIMIT, "{message}");
            assert!(message.contains("principal"), "the refusal does not name the principal's cap: {message}");
        }
    }
    let _wendy = log_on(addr, "wendy").expect("another principal of the realm logs on");
    drop(held);
}

/// The realms that divide the server are counted as it serves them
/// (remediation plan M41 and M37). A shared namespace in the system realm is
/// no tenant: beside one, realm 1 is the only tenant, and may hold every slot
/// and run past any realm-wide rate. A realm a statement declares is a tenant
/// from that statement on, without a restart: realm 1 is then held to its
/// share of the slots and to its realm's rate, and realm 2 logs on. The count
/// once read the file's `[[namespace]]` entries alone — the system realm's
/// among them, and none a statement declared.
#[test]
fn the_tenants_dividing_the_server_are_counted_as_it_serves_them() {
    let secrets = Secrets::new();
    let addr = serve(config_declaring(&secrets), 8);
    // One tenant, beside a shared namespace: six of the eight slots, and
    // more statements than a realm's rate allows.
    let mut alices: Vec<Stream> = (0..6)
        .map(|i| {
            log_on(addr, "alice").unwrap_or_else(|e| {
                panic!("alice's session {i} was refused beside a shared namespace, a server of one tenant: {e:?}")
            })
        })
        .collect();
    for i in 0..6 {
        run(&mut alices[0], "RETURN 1")
            .unwrap_or_else(|e| panic!("realm 1's statement {i} was refused on a server of one tenant: {e:?}"));
    }
    // A second tenant, declared by statement.
    let mut sam = log_on(addr, "sam").expect("the server's administrator logs on");
    run(&mut sam, "CREATE NAMESPACE 1 AS OVERLAY FOR REALM 2").expect("realm 2's namespace is declared");
    // Realm 1 is past its share of the slots, and held to its realm's rate.
    match log_on(addr, "alice") {
        Ok(_) => panic!("realm 1 holds six of eight slots and logged on a seventh beside a declared second tenant"),
        Err((code, message)) => assert_eq!(code, CONNECTION_LIMIT, "{message}"),
    }
    let refused = (0..10).find_map(|_| run(&mut alices[0], "RETURN 1").err());
    match refused {
        Some((code, message)) => {
            assert_eq!(code, "Neo.TransientError.General.RateLimitExceeded", "{message}");
            assert!(message.contains("realm"), "{message}");
        }
        None => panic!("realm 1 ran ten statements past a realm-wide burst of two beside a declared second tenant"),
    }
    let _bob = log_on_patiently(addr, "bob", false).expect("realm 2 logs on");
    drop(alices);
}
