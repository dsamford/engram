#![allow(clippy::disallowed_methods)]
//! A new identity past its tenant's subject limit is refused by name, and no
//! other tenant is held back (L-962; the owner's items 47 and 48). Every
//! identity a record names is an entry the audit subject table keeps for
//! good and rewrites with the rest on every pass that changes it, and a
//! tenant whose identity provider minted fresh subjects — each login a new
//! one, each grant to a fresh name another — grew it without bound. So each
//! tenant's realm holds at most `[audit] subjects_per_tenant` identities:
//! past it, a login of a new identity is refused by name before anything
//! names it on the trail, and so is a grant to one; an identity the realm
//! holds still logs on and is still granted roles; and another tenant's new
//! identities are taken as before.
//!
//! Over TLS, as a deployment serves, through a server whose `[audit]` holds
//! each tenant to three identities.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

/// The identities each tenant's realm may hold here.
const LIMIT: usize = 3;

struct Dirs(PathBuf);

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!("engram-srv-subject-limit-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "secrets"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dirs(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn verifier(&self, name: &str) -> String {
        let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
        let p = self.p(&format!("secrets/{name}.phc"));
        std::fs::write(&p, format!("{phc}\n")).expect("write");
        format!("'file:{}'", p.display())
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// Realm 7, the default coordinate, with its administrator and six users;
/// realm 8 with its administrator and one user; and two identities of no
/// tenant. Each tenant's realm holds [`LIMIT`] identities.
fn config(d: &Dirs) -> SecurityConfig {
    let mut text = format!(
        "[auth]\nadmin_step_up = false\ndual_control = false\n\
         {}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\nsubjects_per_tenant = {LIMIT}\n\n\
         [[namespace]]\nrealm = 8\nnamespace = 1\n\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:7\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:8\"\n",
        pki().tls_section(),
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
    );
    for (who, realm, roles) in [
        ("tad", "7", "[\"tenant_admin:7\", \"reader\"]"),
        ("alice", "7", "[\"reader\"]"),
        ("bob", "7", "[\"reader\"]"),
        ("carol", "7", "[\"reader\"]"),
        ("fay", "7", "[\"reader\"]"),
        ("gus", "7", "[\"reader\"]"),
        ("tess", "8", "[\"tenant_admin:8\", \"reader\"]"),
        ("dave", "8", "[\"reader\"]"),
        // Identities of no tenant: what a single sign-on token from an
        // organisation bound to no realm proves.
        ("zed", "", "[]"),
        ("zoe", "", "[]"),
    ] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {}\nrealms = [{realm}]\nroles = {roles}\n",
            d.verifier(who)
        ));
    }
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

fn serve(sec: SecurityConfig) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (Store::new(), Realm(7), Namespace(1)), cfg);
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
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

/// The next message: its tag, and its first field's code and message when
/// it is a failure.
fn read_one(sock: &mut impl Read) -> (u8, String, String) {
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
            let first = fields.into_iter().next().and_then(|f| f.into_value().ok());
            let text = |k: &str| match &first {
                Some(Value::Map(m)) => match m.get(k) {
                    Some(Value::Str(v)) => v.clone(),
                    _ => String::new(),
                },
                _ => String::new(),
            };
            return (tag, text("code"), text("message"));
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// A LOGON as `who` on a new TLS connection: the connection, or the
/// failure's code and message.
fn log_on(addr: SocketAddr, who: &str) -> Result<Stream, (String, String)> {
    log_on_at(addr, who, &[])
}

/// [`log_on`], its HELLO naming the coordinate `at` (`realm`, `namespace`).
fn log_on_at(addr: SocketAddr, who: &str, at: &[(&str, Value)]) -> Result<Stream, (String, String)> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(at)])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70, "HELLO");
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    match read_one(&mut sock) {
        (0x70, _, _) => Ok(sock),
        (_, code, message) => Err((code, message)),
    }
}

fn session(addr: SocketAddr, who: &str) -> Stream {
    log_on(addr, who).unwrap_or_else(|e| panic!("{who} could not log on: {e:?}"))
}

/// RUN + PULL: `Ok` when it succeeded, or the failure's code and message.
fn run(sock: &mut Stream, q: &str) -> Result<(), (String, String)> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, code, message) = read_one(sock);
    if tag != 0x70 {
        // The PULL is ignored after a failure; RESET for the next statement.
        let _ = read_one(sock);
        sock.write_all(&msg(0x0F, vec![])).expect("reset");
        assert_eq!(read_one(sock).0, 0x70, "RESET");
        return Err((code, message));
    }
    loop {
        match read_one(sock).0 {
            0x71 => {}
            0x70 => return Ok(()),
            other => panic!("unexpected 0x{other:02X} while pulling {q}"),
        }
    }
}

#[test]
fn a_new_identity_past_its_tenants_subject_limit_is_refused_by_name() {
    let d = Dirs::new("limit");
    let addr = serve(config(&d));

    // Realm 7's administrator and two users take its three identities.
    let mut tad = session(addr, "tad");
    for who in ["alice", "bob"] {
        drop(session(addr, who));
    }
    // A fourth is refused by name.
    let refused = log_on(addr, "carol").map(drop).expect_err("a fourth identity of realm 7 logged on");
    assert_eq!(refused.0, "Neo.ClientError.Security.Unauthorized", "{refused:?}");
    assert!(
        refused.1.contains("realm 7's audit subject table holds 3 identities") && refused.1.contains("subjects_per_tenant"),
        "the refusal does not say what was refused: {refused:?}"
    );
    // An identity realm 7 holds still logs on.
    drop(session(addr, "alice"));

    // A grant to a new identity is refused by name too, before its record
    // names it; one to an identity realm 7 holds is made.
    run(&mut tad, "CREATE ROLE staff FOR REALM 7").expect("a role");
    let granted = run(&mut tad, "GRANT ROLE staff FOR REALM 7 TO USER 'erin'").expect_err("a grant to a fourth identity");
    assert!(
        granted.0 == "Neo.ClientError.Statement.SemanticError" && granted.1.contains("realm 7's audit subject table"),
        "the grant to a new identity past the limit was not refused by name: {granted:?}"
    );
    run(&mut tad, "GRANT ROLE staff FOR REALM 7 TO USER 'bob'").expect("a grant to an identity realm 7 holds");

    // Realm 8 is not held back: its new identities log on and are granted
    // roles, up to its own limit.
    let mut tess = session(addr, "tess");
    drop(session(addr, "dave"));
    run(&mut tess, "CREATE ROLE staff FOR REALM 8").expect("a role");
    run(&mut tess, "GRANT ROLE staff FOR REALM 8 TO USER 'erin'").expect("a grant to realm 8's third identity");
    let past = run(&mut tess, "GRANT ROLE staff FOR REALM 8 TO USER 'frank'").expect_err("realm 8's fourth identity");
    assert!(past.1.contains("realm 8's audit subject table"), "{past:?}");
    // And realm 7 is as it was.
    assert!(log_on(addr, "carol").is_err(), "realm 8's identities gave realm 7 room");
}

/// The size of the trail's subject table on disk, its segments together,
/// once the trail has written what it holds: unchanged for three seconds,
/// three of its passes.
fn table_settled(d: &Dirs) -> u64 {
    let table = d.p("audit/subjects");
    let size = || -> u64 {
        std::fs::read_dir(&table)
            .map(|dir| dir.flatten().filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum())
            .unwrap_or(0)
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    let (mut last, mut since) = (size(), Instant::now());
    loop {
        std::thread::sleep(Duration::from_millis(100));
        let now = size();
        if now != last {
            (last, since) = (now, Instant::now());
        } else if since.elapsed() >= Duration::from_secs(3) && now > 0 {
            return now;
        }
        assert!(Instant::now() < deadline, "the subject table never settled");
    }
}

/// A LOGON naming a graph its identity cannot open is no way past the limit
/// (L-962; the review of P-owner-audit-scale). The limit was asked only once
/// the coordinate was proven. A coordinate the identity could not prove was
/// refused before that, on a record naming the identity as its actor, filed
/// in the server's own realm, which no limit holds, and pseudonymised there
/// for good. So a tenant whose identity provider minted a fresh subject for
/// each login, each naming a realm it could not open, grew the table without
/// bound. Now an identity is counted against its own tenant before its
/// coordinate is looked at, and past the limit it is refused by name. An
/// identity of no tenant, which no limit holds, is named on its refusal as
/// the identity its credential claimed: a party, which the table holds
/// within a bound, never a subject. Asserted on the table's own file.
#[test]
fn a_logon_naming_a_graph_its_identity_cannot_open_is_no_way_past_the_limit() {
    let d = Dirs::new("unprovable");
    let addr = serve(config(&d));

    // Realm 7's three identities.
    let tad = session(addr, "tad");
    for who in ["alice", "bob"] {
        drop(session(addr, who));
    }
    let before = table_settled(&d);

    // Fresh identities of realm 7, each naming realm 8's graph, which none of
    // them may open; and identities of no tenant, asking for the default.
    let realm_8 = [("realm", Value::Int(8)), ("namespace", Value::Int(1))];
    let fresh: Vec<_> = ["carol", "fay", "gus"]
        .into_iter()
        .map(|who| (who, log_on_at(addr, who, &realm_8).map(drop).expect_err("a graph it may not open")))
        .collect();
    let tenantless: Vec<_> = ["zed", "zoe"]
        .into_iter()
        .map(|who| (who, log_on(addr, who).map(drop).expect_err("an identity of no tenant opened a graph")))
        .collect();
    let after = table_settled(&d);
    assert_eq!(
        after, before,
        "logons naming graphs their identities could not open grew the subject table from {before} to {after} bytes"
    );
    // Realm 7's were refused by name for realm 7's limit, not for the graph
    // they named.
    for (who, refused) in fresh {
        assert_eq!(refused.0, "Neo.ClientError.Security.Unauthorized", "{who}: {refused:?}");
        assert!(
            refused.1.contains("realm 7's audit subject table holds 3 identities"),
            "{who}, a fourth identity of realm 7, was not refused for realm 7's limit: {refused:?}"
        );
    }
    for (who, refused) in tenantless {
        assert_eq!(refused.0, "Neo.ClientError.Security.Unauthorized", "{who}: {refused:?}");
    }
    // Realm 7's own identities still log on, and realm 8's are not held back.
    drop(session(addr, "alice"));
    drop(session(addr, "dave"));
    drop(tad);
}
