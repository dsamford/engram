#![allow(clippy::disallowed_methods)]
//! A grant this release does not enforce is refused when it is made
//! (remediation plan H3; gate G2). What each pair does is the enforcement
//! matrix's to say (`engram_authz::ENFORCEMENT`), and these tests are driven
//! by it: every pair it marks enforced is taken, as a statement and in the
//! configuration file, and every pair it marks not enforced — TRAVERSE, a
//! DELETE or a SCHEMA below the graph, a GRANT of READ or WRITE on one
//! property, a GRANT of EXECUTE — is refused by name. Before phase A each of
//! those was stored, listed as granted or denied, and did nothing: a `DENY
//! WRITE … NODES Payroll` that forbade no write. (That one is now enforced;
//! the behaviour of every enforced pair is
//! `engram-bolt/tests/every_grant_is_enforced_or_refused.rs`.) One already in
//! the catalogue is a weakened default on the configuration's audit record,
//! and `SHOW PRIVILEGES` says it is not enforced. A session without the right
//! to make a grant is refused for want of it, on the record, before any of
//! this. A grant conditioned on the principal's attributes is taken, and
//! listed with its condition. A deny of EXECUTE names a procedure the server
//! has, in whatever case it is written.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_authz::{
    Action, AttrPredicate, CatalogueRow, ENFORCEMENT, Effect, Enforcement, Grant, Resource, ResourceKind, not_enforced,
};
use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Partition, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::{NamespaceRegistry, NamespaceRole, Store, StoredValue, SystemWrite, system_commit};
use engram_test_tls::{Stream, pki};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dirs(PathBuf);

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-unenforced-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "export", "secrets"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dirs(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn export(&self) -> String {
        std::fs::read_to_string(self.p("export/audit.jsonl")).unwrap_or_default()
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

/// A security administrator, realm 7's administrator, a tenant role and a
/// server role that nobody holds — grants are made to them, never used.
/// The server serves TLS, as a deployment does, and the grants are made over
/// it with `admin_step_up` off.
fn config(d: &Dirs) -> SecurityConfig {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.p("secrets/pw.phc"), format!("{phc}\n")).expect("write");
    let verifier = format!("'file:{}'", d.p("secrets/pw.phc").display());
    let mut text = format!(
        "[auth]\nadmin_step_up = false\n\n\
         {}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [[auth.role]]\nname = \"staff\"\nrealm = 7\n\
         [[auth.role]]\nname = \"ops\"\n",
        pki().tls_section(),
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        lit(&d.p("export/audit.jsonl")),
    );
    for (who, realms, roles) in [("sec", "[]", "[\"security_admin\"]"), ("tad", "[7]", "[\"tenant_admin:7\"]")] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {verifier}\nrealms = {realms}\nroles = {roles}\n"
        ));
    }
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

fn serve(sec: SecurityConfig, store: Store) -> SocketAddr {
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

fn session(addr: SocketAddr, who: &str) -> Stream {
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
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70, "HELLO");
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    let (tag, f) = read_one(&mut sock);
    assert_eq!(tag, 0x70, "{who} logs on: {f:?}");
    sock
}

/// RUN + PULL: `Ok(records)` or `Err((code, message))`, the session reset
/// after a failure.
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

fn wait_for_export(d: &Dirs, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = d.export();
        if text.contains(needle) {
            return text;
        }
        assert!(Instant::now() < deadline, "no {needle} in the audit export:\n{text}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn text_of(v: &Value) -> String {
    match v {
        Value::Str(t) => t.clone(),
        other => panic!("not a string: {other:?}"),
    }
}

/// `SHOW PRIVILEGES FOR ROLE role`, as `(access, action, resource)`.
fn privileges_of(sock: &mut Stream, role: &str) -> Vec<(String, String, String)> {
    let mut rows: Vec<(String, String, String)> = ok(sock, &format!("SHOW PRIVILEGES FOR ROLE {role}"))
        .iter()
        .map(|r| (text_of(&r[1]), text_of(&r[2]), text_of(&r[3])))
        .collect();
    rows.sort();
    rows
}

// ─── The pairs ──────────────────────────────────────────────────────────────

/// One resource of each kind, as a statement writes it, as the server names
/// it back, and as the configuration file spells it; and who may grant on
/// it, to which role.
fn resource_of(kind: ResourceKind) -> (&'static str, &'static str, &'static str, &'static str, &'static str) {
    match kind {
        ResourceKind::Server => ("SERVER", "server", "server", "sec", "ops"),
        ResourceKind::Realm => ("REALM 7", "realm 7", "realm:7", "tad", "staff"),
        ResourceKind::Namespace => ("GRAPH 7/1", "graph 7/1", "namespace:7/1", "tad", "staff"),
        ResourceKind::Label => ("GRAPH 7/1 NODES Payroll", "graph 7/1 nodes Payroll", "label:7/1/Payroll", "tad", "staff"),
        ResourceKind::RelType => {
            ("GRAPH 7/1 RELATIONSHIPS PAYS", "graph 7/1 relationships PAYS", "reltype:7/1/PAYS", "tad", "staff")
        }
        ResourceKind::Property => {
            ("GRAPH 7/1 PROPERTIES salary", "graph 7/1 properties salary", "property:7/1/salary", "tad", "staff")
        }
        ResourceKind::Procedure => (
            "PROCEDURE engram.checkpoint",
            "procedure engram.checkpoint",
            "procedure:engram.checkpoint",
            "sec",
            "ops",
        ),
    }
}

/// Every pair the model takes, with each effect, as the matrix decides it:
/// `(effect, action, kind, enforced)`. A pair the model refuses outright is
/// the model's refusal, not this one's.
fn every_pair() -> Vec<(Effect, Action, ResourceKind, bool)> {
    let mut out = Vec::new();
    for (action, row) in ENFORCEMENT {
        for (i, kind) in ResourceKind::ALL.into_iter().enumerate() {
            if row[i] == Enforcement::Refused {
                continue;
            }
            for effect in [Effect::Allow, Effect::Deny] {
                out.push((effect, action, kind, not_enforced(effect, action, kind).is_none()));
            }
        }
    }
    out
}

/// Every pair the model takes and nothing enforces, as statements: `(who
/// makes it, statement, the action, the resource as the server names it)`.
fn unenforced_statements() -> Vec<(&'static str, String, &'static str, &'static str)> {
    let mut out: Vec<_> = every_pair()
        .into_iter()
        .filter(|(.., enforced)| !enforced)
        .map(|(effect, action, kind, _)| {
            let (on, named, _, who, role) = resource_of(kind);
            (who, format!("{} {} ON {on} TO {role}", effect.word(), action.word()), action.word(), named)
        })
        .collect();
    // A shared corpus's grants go the same way.
    for verb in ["GRANT", "DENY"] {
        out.push(("sec", format!("{verb} TRAVERSE ON GRAPH 0/5 TO ops"), "TRAVERSE", "graph 0/5"));
    }
    out
}

/// Every pair that IS enforced, as statements, and what `SHOW PRIVILEGES`
/// lists for each: `(who makes it, statement, (access, action, resource))`.
fn enforced_statements() -> Vec<(&'static str, String, (String, String, String))> {
    let mut out: Vec<_> = every_pair()
        .into_iter()
        .filter(|(.., enforced)| *enforced)
        .map(|(effect, action, kind, _)| {
            let (on, named, _, who, role) = resource_of(kind);
            let access = if effect == Effect::Allow { "GRANTED" } else { "DENIED" };
            (
                who,
                format!("{} {} ON {on} TO {role}", effect.word(), action.word()),
                (access.to_string(), action.word().to_string(), named.to_string()),
            )
        })
        .collect();
    out.push((
        "sec",
        "GRANT READ ON GRAPH 0/5 TO ops".into(),
        ("GRANTED".into(), "READ".into(), "graph 0/5".into()),
    ));
    out
}

// ─── The tests ──────────────────────────────────────────────────────────────

#[test]
fn every_unenforced_pair_is_refused_by_name_as_a_statement_and_every_enforced_one_is_taken() {
    let d = Dirs::new("statements");
    let addr = serve(config(&d), Store::new());
    let mut sec = session(addr, "sec");
    let mut tad = session(addr, "tad");

    for (who, q, action, named) in unenforced_statements() {
        let sock = if who == "sec" { &mut sec } else { &mut tad };
        let (code, m) = refused(sock, &q);
        assert_eq!(code, "Neo.ClientError.Statement.SemanticError", "{q}: {m}");
        assert!(
            m.contains(action) && m.contains(named) && m.contains("not enforced"),
            "{q}: the refusal names the action, the resource, and that it is not enforced: {m}"
        );
    }
    let mut taken: Vec<(String, (String, String, String))> = Vec::new();
    for (who, q, row) in enforced_statements() {
        let sock = if who == "sec" { &mut sec } else { &mut tad };
        ok(sock, &q);
        taken.push((if who == "sec" { "ops" } else { "staff" }.to_string(), row));
    }

    // Nothing refused was stored: each role holds exactly what was taken,
    // and every one of those is enforced.
    for role in ["staff", "ops"] {
        let mut want: Vec<(String, String, String)> =
            taken.iter().filter(|(r, _)| r == role).map(|(_, row)| row.clone()).collect();
        want.sort();
        assert_eq!(privileges_of(&mut sec, role), want, "{role} holds only what was taken");
    }
    for r in ok(&mut sec, "SHOW PRIVILEGES") {
        assert_eq!(r.get(7), Some(&s("enforced")), "{r:?}");
    }
}

/// A session without the right to make a grant is refused for want of it —
/// `Forbidden`, and on the audit trail — whatever the grant names. That this
/// release would not enforce it is said only to an administrator who may make
/// it: an unprivileged probe of the administrative statements stays on the
/// record, as it was before those grants were refused.
#[test]
fn an_unenforced_grant_from_a_session_without_the_right_is_refused_for_want_of_it_on_the_record() {
    let d = Dirs::new("unrighted");
    let addr = serve(config(&d), Store::new());
    // Realm 7's administrator: no right on the server, none in realm 8.
    let mut tad = session(addr, "tad");
    for (q, on) in [("GRANT EXECUTE ON SERVER TO ops", "server"), ("DENY DELETE ON REALM 8 TO staff", "realm 8")] {
        let (code, m) = refused(&mut tad, q);
        assert_eq!(code, "Neo.ClientError.Security.Forbidden", "{q}: refused for want of the right: {m}");
        assert!(!m.contains("not enforced"), "{q}: an unprivileged session is not told what is enforced: {m}");
        let resource = format!("\"resource\":\"{on}\"");
        let text = wait_for_export(&d, &resource);
        assert!(
            text.lines().any(|l| l.contains("\"event\":\"denied\"") && l.contains(&resource)),
            "{q}: the refusal is on the audit trail: {text}"
        );
    }
    // Nothing was stored.
    let mut sec = session(addr, "sec");
    assert_eq!(privileges_of(&mut sec, "ops"), Vec::new());
    assert_eq!(privileges_of(&mut sec, "staff"), Vec::new());
}

#[test]
fn an_unenforced_grant_in_the_configuration_file_refuses_the_boot() {
    let parse = |role: &str, effect: &str, action: &str, resource: &str| {
        SecurityConfig::parse(&format!(
            "[auth]\n\
             [[auth.role]]\nname = \"staff\"\nrealm = 7\n\
             [[auth.role]]\nname = \"ops\"\n\
             [[auth.grant]]\nrole = \"{role}\"\neffect = \"{effect}\"\naction = \"{action}\"\nresource = \"{resource}\"\n"
        ))
    };
    // The configuration file's spelling of each action.
    let word = |a: Action| match a {
        Action::SchemaWrite => "schema_write".to_string(),
        a => a.word().to_ascii_lowercase(),
    };
    // `(role, effect, action, resource)`, as the file spells each, and the
    // pair as the release names it.
    type Row = (&'static str, &'static str, String, &'static str, String);
    let (mut unenforced, mut enforced): (Vec<Row>, Vec<Row>) = (Vec::new(), Vec::new());
    for (effect, action, kind, is_enforced) in every_pair() {
        let (_, _, spelled, _, role) = resource_of(kind);
        let pair = format!("{} {}", effect.word(), action.word());
        let effect = if effect == Effect::Allow { "allow" } else { "deny" };
        let row = (role, effect, word(action), spelled, pair);
        if is_enforced {
            enforced.push(row);
        } else {
            unenforced.push(row);
        }
    }
    // A refusal of the file names the grant by its place and the pair it
    // asks, in the release's words, and quotes nothing from the file: the
    // resource's name — a label, a property, a procedure — is a value the
    // file holds.
    for (role, effect, action, resource, pair) in unenforced {
        let action = action.as_str();
        match parse(role, effect, action, resource) {
            Ok(_) => panic!("{effect} {action} on {resource} was taken from the configuration file"),
            Err(e) => {
                let e = e.to_string();
                assert!(
                    e.contains("auth.grant #1")
                        && e.contains(&pair)
                        && e.contains("not enforced")
                        && resource.split_once(':').is_none_or(|(_, named)| !e.contains(named)),
                    "{effect} {action} on {resource}: the refusal names the grant by its place and its pair, says it \
                     is not enforced, and quotes nothing from the file: {e}"
                );
            }
        }
    }

    for (role, effect, action, resource, _) in enforced {
        if let Err(e) = parse(role, effect, &action, resource) {
            panic!("{effect} {action} on {resource} is enforced and was refused: {e}");
        }
    }
}

/// A grant row as the server keys it in a store that does not seal at rest.
fn catalogue_put(row: &CatalogueRow) -> SystemWrite {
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

#[test]
fn a_stored_unenforced_grant_is_a_weakened_default_on_the_record_and_listed_as_not_enforced() {
    // A catalogue written before this release refused them: three grants
    // nothing enforces, and three that are — two with a condition, which a
    // session evaluates on its principal's attributes.
    let tenant = |action, effect, resource| {
        Grant::new("staff", effect, action, resource).expect("the model takes it").granted_by("local/tad")
    };
    let graph = Resource::Namespace(Realm(7), Namespace(1));
    let payroll = Resource::Label { realm: Realm(7), ns: Namespace(1), label: "Payroll".into() };
    let salary = Resource::Property { realm: Realm(7), ns: Namespace(1), property: "salary".into() };
    let rows = [
        tenant(Action::Delete, Effect::Deny, payroll.clone()),
        tenant(Action::Traverse, Effect::Deny, graph),
        Grant::new("ops", Effect::Allow, Action::Execute, Resource::Procedure("engram.checkpoint".into()))
            .expect("the model takes it")
            .granted_by("local/sec"),
        tenant(Action::Read, Effect::Allow, Resource::Realm(Realm(7)))
            .when(vec![AttrPredicate::Eq("dept".into(), "finance".into())])
            .expect("a small condition"),
        tenant(Action::Read, Effect::Deny, salary),
        tenant(Action::Read, Effect::Deny, payroll)
            .when(vec![AttrPredicate::Eq("dept".into(), "sales".into())])
            .expect("a small condition"),
    ];
    let store = Store::new();
    let mut reg = NamespaceRegistry::new();
    reg.declare(engram_authz::AUTHZ_NS, NamespaceRole::System).expect("declare");
    let cap = reg.mint_system_write().expect("the one capability");
    let writes = rows.iter().map(|g| catalogue_put(&CatalogueRow::Grant(g.clone()))).collect();
    system_commit(&store, &reg, &cap, engram_authz::AUTHZ_NS, writes).expect("the rows are written");

    let d = Dirs::new("stored");
    let addr = serve(config(&d), store);
    let mut sec = session(addr, "sec");

    // The configuration's record names each as a weakened default.
    let text = wait_for_export(&d, "\"weakened\"");
    let record = text.lines().find(|l| l.contains("\"weakened\"")).expect("the configuration record");
    for (named, what) in [
        ("DENY DELETE on graph 7/1 nodes Payroll", "a stored deny of a delete below the graph"),
        ("DENY TRAVERSE on graph 7/1", "a stored deny of TRAVERSE"),
        ("GRANT EXECUTE on procedure engram.checkpoint", "a stored grant of EXECUTE"),
    ] {
        assert!(
            record.contains(named) && record.contains("not enforced"),
            "{what} is a weakened default on the configuration's record: {record}"
        );
    }
    assert!(!record.contains("properties salary"), "an enforced deny is no weakening: {record}");
    assert!(!record.contains("GRANT READ on realm 7"), "a conditioned grant, evaluated, is no weakening: {record}");
    assert!(
        !record.contains("DENY READ on graph 7/1 nodes Payroll"),
        "a conditioned deny, evaluated, is no weakening: {record}"
    );

    // SHOW PRIVILEGES says which rows are not enforced.
    let shown = ok(&mut sec, "SHOW PRIVILEGES");
    let listed = |access: &str, action: &str, resource: &str| {
        let row = shown
            .iter()
            .find(|r| r[1] == s(access) && r[2] == s(action) && r[3] == s(resource))
            .unwrap_or_else(|| panic!("{access} {action} {resource} is listed: {shown:?}"));
        (row.get(7).cloned(), row.get(8).cloned())
    };
    let enforcement = |access: &str, action: &str, resource: &str| listed(access, action, resource).0;
    assert_eq!(enforcement("DENIED", "DELETE", "graph 7/1 nodes Payroll"), Some(s("not enforced")));
    assert_eq!(enforcement("DENIED", "TRAVERSE", "graph 7/1"), Some(s("not enforced")));
    assert_eq!(enforcement("GRANTED", "EXECUTE", "procedure engram.checkpoint"), Some(s("not enforced")));
    assert_eq!(listed("GRANTED", "READ", "realm 7"), (Some(s("enforced")), Some(s("attr.dept = 'finance'"))));
    assert_eq!(listed("DENIED", "READ", "graph 7/1 properties salary"), (Some(s("enforced")), Some(Value::Null)));
    assert_eq!(listed("DENIED", "READ", "graph 7/1 nodes Payroll"), (Some(s("enforced")), Some(s("attr.dept = 'sales'"))));

    // The remedy is not refused: the tenant's administrator revokes one.
    let mut tad = session(addr, "tad");
    ok(&mut tad, "REVOKE DENY DELETE ON GRAPH 7/1 NODES Payroll FROM staff");
    let left = privileges_of(&mut sec, "staff");
    assert!(
        !left.iter().any(|(_, action, _)| action == "DELETE"),
        "the revoked deny is gone: {left:?}"
    );
}

/// `GRANT … WHERE attr.k = 'v' | attr.k IN [...]` (decision D16) is taken from
/// a tenant's administrator, stored, and listed by `SHOW PRIVILEGES` with its
/// condition; a condition past the grammar's bound is refused by name.
#[test]
fn a_conditioned_grant_is_taken_and_listed_with_its_condition() {
    let d = Dirs::new("conditioned");
    let addr = serve(config(&d), Store::new());
    let mut tad = session(addr, "tad");
    ok(&mut tad, "GRANT READ ON GRAPH 7/1 TO staff WHERE attr.dept = 'hr' AND attr.region IN ['eu', 'uk']");
    ok(&mut tad, "DENY READ ON GRAPH 7/1 NODES Payroll TO staff WHERE attr.clearance = 'low'");
    let many = (0..=engram_authz::model::MAX_CONDITION_TERMS)
        .map(|i| format!("attr.k{i} = 'v'"))
        .collect::<Vec<_>>()
        .join(" AND ");
    let (code, m) = refused(&mut tad, &format!("GRANT READ ON GRAPH 7/1 TO staff WHERE {many}"));
    assert_eq!(code, "Neo.ClientError.Statement.SemanticError", "{m}");
    assert!(m.contains("condition"), "the refusal names the condition's bound: {m}");
    let mut sec = session(addr, "sec");
    let rows = ok(&mut sec, "SHOW PRIVILEGES FOR ROLE staff");
    let conditions: Vec<(String, Value)> = rows.iter().map(|r| (text_of(&r[3]), r[8].clone())).collect();
    assert!(
        conditions.contains(&("graph 7/1".into(), s("attr.dept = 'hr' AND attr.region IN ['eu', 'uk']"))),
        "{conditions:?}"
    );
    assert!(conditions.contains(&("graph 7/1 nodes Payroll".into(), s("attr.clearance = 'low'"))), "{conditions:?}");
    for r in &rows {
        assert_eq!(r.get(7), Some(&s("enforced")), "a condition is evaluated, so it is enforced: {r:?}");
    }
}

/// A deny of EXECUTE names a procedure as a call does, in any case, and names
/// one the server has. One stored as it was spelled never matched the
/// lower-cased call, and one naming no procedure is listed as enforced and
/// forbids nothing — a mistyped name an operator trusts to bar a call — so it
/// is refused by name, as a statement and in the configuration file.
#[test]
fn a_deny_of_execute_names_a_procedure_the_server_has() {
    let d = Dirs::new("procedures");
    let addr = serve(config(&d), Store::new());
    let mut sec = session(addr, "sec");
    let (code, m) = refused(&mut sec, "DENY EXECUTE ON PROCEDURE db.lables TO ops");
    assert_eq!(code, "Neo.ClientError.Statement.SemanticError", "{m}");
    assert!(m.contains("db.lables") && m.contains("no procedure"), "the refusal names the procedure: {m}");
    ok(&mut sec, "DENY EXECUTE ON PROCEDURE DB.Labels TO ops");
    assert_eq!(
        privileges_of(&mut sec, "ops"),
        vec![("DENIED".to_string(), "EXECUTE".to_string(), "procedure db.labels".to_string())],
        "kept as a call names it"
    );
    let parse = |resource: &str| {
        SecurityConfig::parse(&format!(
            "[auth]\n\
             [[auth.role]]\nname = \"ops\"\n\
             [[auth.grant]]\nrole = \"ops\"\neffect = \"deny\"\naction = \"execute\"\nresource = \"{resource}\"\n"
        ))
    };
    // The file's deny is refused by its place, without the name it gives: a
    // configuration refusal quotes nothing from the file.
    let e = parse("procedure:db.lables").err().map(|e| e.to_string()).unwrap_or_default();
    assert!(
        e.contains("auth.grant #1") && e.contains("no procedure") && !e.contains("db.lables"),
        "the file's deny is refused, by its place: {e}"
    );
    if let Err(e) = parse("procedure:DB.Labels") {
        panic!("a deny of a procedure the server has is taken from the file: {e}");
    }
}

/// A procedure is named in any case wherever a statement names one, not only
/// where a grant is made. When only the grant resolved the name, a deny made
/// as `db.Labels` was stored as `db.labels` and went on biting, but `SHOW
/// PRIVILEGES ON PROCEDURE db.Labels` left it out and `REVOKE … db.Labels`
/// found nothing to take back: an access review in the spelling that made the
/// deny saw none, and the deny could not be revoked as it was written.
#[test]
fn a_deny_of_execute_is_reviewed_and_revoked_in_the_case_it_was_written() {
    let d = Dirs::new("procedure-case");
    let addr = serve(config(&d), Store::new());
    let mut sec = session(addr, "sec");
    ok(&mut sec, "DENY EXECUTE ON PROCEDURE db.Labels TO ops");
    let listed = |rows: Vec<Vec<Value>>| {
        rows.iter()
            .map(|r| (text_of(&r[0]), text_of(&r[1]), text_of(&r[2]), text_of(&r[3])))
            .collect::<Vec<_>>()
    };
    let the_deny = vec![(
        "ops".to_string(),
        "DENIED".to_string(),
        "EXECUTE".to_string(),
        "procedure db.labels".to_string(),
    )];
    for spelled in ["db.Labels", "DB.LABELS", "db.labels"] {
        assert_eq!(
            listed(ok(&mut sec, &format!("SHOW PRIVILEGES ON PROCEDURE {spelled}"))),
            the_deny,
            "SHOW PRIVILEGES ON PROCEDURE {spelled} lists the deny"
        );
    }
    ok(&mut sec, "REVOKE DENY EXECUTE ON PROCEDURE db.Labels FROM ops");
    assert_eq!(privileges_of(&mut sec, "ops"), Vec::new(), "the deny is revoked in the case it was written");
    // Taken back once, it is not there to take back again, in any spelling.
    let (code, m) = refused(&mut sec, "REVOKE DENY EXECUTE ON PROCEDURE DB.LABELS FROM ops");
    assert_eq!(code, "Neo.ClientError.Statement.SemanticError", "{m}");
    assert!(m.contains("nothing grants") && m.contains("procedure db.labels"), "{m}");
}
