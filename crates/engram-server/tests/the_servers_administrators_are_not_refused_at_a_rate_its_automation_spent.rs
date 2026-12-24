#![allow(clippy::disallowed_methods)]
//! The server's own administrators are held to their own limits, not to one
//! allowance they all share (remediation plan G4-fair-share, F132).
//!
//! A session bound to no graph whose principal belongs to no tenant, or to
//! more than one, acts in the system realm: the server's own administrators,
//! the operator's automation among them. While more than one tenant is
//! served, every tenant's identities are held together to their realm's
//! statement allowance and its share of the connections, so that a tenant
//! minting identities gains nothing by it. The system realm was held to the
//! same, as though it were a tenant: the operator's automation spending the
//! realm's statements, or holding its share of the connections, left the
//! security administrator's next statement, or next connection, refused. The
//! system realm's identities are the operator's, declared by the operator, so
//! the system realm is held to no realm-wide allowance and no connection
//! share; each of its identities is still held to its own limits.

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
use engram_test_tls::{Stream, pki};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// The realm-wide allowance: three statements from rest, one a second after.
const REALM_BURST: usize = 3;

/// The server's connections, and so the half of them one realm may hold.
const MAX_CONNECTIONS: usize = 8;
const REALM_SHARE: usize = MAX_CONNECTIONS / 2;

/// A directory of the server's files, removed on drop.
struct Dirs(PathBuf);

impl Dirs {
    fn new() -> Dirs {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-admins-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        for sub in ["conf", "audit", "beacons"] {
            std::fs::create_dir_all(d.join(sub)).expect("dir");
        }
        Dirs(d)
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Two tenants, realms 1 and 2, held to a realm-wide allowance of
/// [`REALM_BURST`] statements; `bot`, the operator's automation, and `sec`,
/// its security administrator, both of the system realm. The server serves
/// TLS, as a deployment does, and both administer over it with
/// `admin_step_up` off.
fn config(d: &Dirs) -> SecurityConfig {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    let verifier = d.0.join("pw.phc");
    std::fs::write(&verifier, format!("{phc}\n")).expect("write");
    let mut text = format!(
        "[auth]\nadmin_step_up = false\n\n{}\n\
         [keys]\nkeystore = '{}'\nunlock_file = '{}'\n\n\
         [audit]\ndir = '{}'\nbeacons = '{}'\n\n\
         [limits]\nrealm_statements_per_second = 1\nrealm_statement_burst = {REALM_BURST}\n\n\
         [[namespace]]\nrealm = 2\nnamespace = 1\n\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n",
        pki().tls_section(),
        d.0.join("conf/keystore").display(),
        d.0.join("conf/unlock").display(),
        d.0.join("audit").display(),
        d.0.join("beacons/beacons").display(),
    );
    for (who, realms, roles) in [
        ("alice", "[1]", "[\"reader\"]"),
        ("bot", "[]", "[\"security_admin\"]"),
        ("sec", "[]", "[\"security_admin\"]"),
    ] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = 'file:{}'\nrealms = {realms}\nroles = {roles}\n",
            verifier.display()
        ));
    }
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

fn serve(security: SecurityConfig) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(security)),
        read_timeout: Some(Duration::from_secs(20)),
        max_connections: MAX_CONNECTIONS,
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

/// A failure's code and message.
fn failure(m: &std::collections::BTreeMap<String, Value>) -> (String, String) {
    let text = |k: &str| match m.get(k) {
        Some(Value::Str(v)) => v.clone(),
        other => format!("{other:?}"),
    };
    (text("code"), text("message"))
}

/// A session logged on as `who`, or what its LOGON was refused with.
fn log_on(addr: SocketAddr, who: &str) -> Result<Stream, (String, String)> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("the version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert!(matches!(read_one(&mut sock), Some((0x70, _))), "HELLO");
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    match read_one(&mut sock) {
        Some((0x70, _)) => Ok(sock),
        Some((_, m)) => Err(failure(&m)),
        None => Err(("(none)".into(), format!("{who}'s connection closed before its LOGON was answered"))),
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
            assert!(matches!(read_one(sock), Some((0x7E, _))), "the PULL behind a failed RUN is IGNORED");
            sock.write_all(&msg(0x0F, vec![])).expect("reset");
            assert!(matches!(read_one(sock), Some((0x70, _))), "RESET");
            Err(failure(&m))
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

#[test]
fn the_servers_administrators_are_not_refused_at_a_rate_its_automation_spent() {
    let d = Dirs::new();
    let addr = serve(config(&d));
    let mut sec = log_on(addr, "sec").unwrap_or_else(|e| panic!("sec logs on: {e:?}"));

    // The operator's automation spends a realm's whole allowance.
    let mut bot = log_on(addr, "bot").unwrap_or_else(|e| panic!("bot logs on: {e:?}"));
    for i in 0..REALM_BURST {
        run(&mut bot, "SHOW ROLES").unwrap_or_else(|e| panic!("the automation's statement {i} was refused: {e:?}"));
    }
    // The security administrator's statement is still admitted.
    run(&mut sec, "SHOW ROLES").unwrap_or_else(|e| {
        panic!(
            "the security administrator's statement was refused after the operator's automation spent \
             {REALM_BURST} statements: {e:?}"
        )
    });
    // And the automation is held to its own allowance alone.
    for i in REALM_BURST..2 * REALM_BURST {
        run(&mut bot, "SHOW ROLES").unwrap_or_else(|e| panic!("the automation's statement {i} was refused: {e:?}"));
    }

    // The automation holds a tenant's share of the connections, and more;
    // the security administrator still connects.
    let held: Vec<Stream> = (0..REALM_SHARE)
        .map(|i| log_on(addr, "bot").unwrap_or_else(|e| panic!("the automation's connection {i}: {e:?}")))
        .collect();
    let again = log_on(addr, "sec").unwrap_or_else(|e| {
        panic!(
            "the security administrator's connection was refused with the operator's automation holding {} of \
             the {MAX_CONNECTIONS} connections: {e:?}",
            REALM_SHARE + 1
        )
    });

    // A tenant is still held to its realm's allowance.
    let mut alice = log_on(addr, "alice").unwrap_or_else(|e| panic!("alice logs on: {e:?}"));
    let refused = (0..2 * REALM_BURST).find_map(|_| run(&mut alice, "RETURN 1").err());
    let (code, message) = refused.expect("a tenant's identity ran past its realm's allowance");
    assert_eq!(code, "Neo.TransientError.General.RateLimitExceeded", "{message}");
    assert!(message.contains("realm"), "the refusal does not name the realm's limit: {message}");
    drop((held, again, bot, sec, alice));
}
