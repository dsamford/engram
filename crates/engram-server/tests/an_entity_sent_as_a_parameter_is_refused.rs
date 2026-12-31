#![allow(clippy::disallowed_methods)]
//! A client value carries no entity identity (security remediation H2, gate
//! G1). A node, relationship or path a client sends decodes to an entity whose
//! id, labels and endpoints the client chose, and `endNode($r)` then fetched
//! whatever node that id named — past the session's scope. So the server
//! refuses every such structure, and any structure it has no value for,
//! wherever it sits in the parameters or an extras map — or as one — with
//! `Neo.ClientError.Statement.TypeError`; the session survives the refusal,
//! and a HELLO or LOGON refused ends the connection. Plain values, containers,
//! points and the whole temporal set still pass; a point of a coordinate system
//! nobody has is an argument error, as `point()` of one is, and the session
//! survives that too. An entity is still named the
//! way a driver names one: by its element id, as a string. The socket is a
//! TLS session, as a deployment's is.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack, encode_value};
use engram_cypher::{PointValue, Srid, Value};
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dirs(PathBuf);

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-entity-param-{tag}-{}-{}",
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
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// `wes` writes the whole graph; `pat` reads only people, and who knows whom.
/// And the harness's `[tls]`.
fn config(d: &Dirs) -> SecurityConfig {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.p("secrets/pw.phc"), format!("{phc}\n")).expect("write");
    let verifier = format!("'file:{}'", d.p("secrets/pw.phc").display());
    let mut text = format!(
        "[auth]\nadmin_step_up = false\n\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [[auth.role]]\nname = \"writer\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"read\"\nresource = \"realm:7\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"write\"\nresource = \"realm:7\"\n\
         [[auth.role]]\nname = \"people\"\nrealm = 7\n\
         [[auth.grant]]\nrole = \"people\"\naction = \"read\"\nresource = \"label:7/1/Person\"\n\
         [[auth.grant]]\nrole = \"people\"\naction = \"read\"\nresource = \"reltype:7/1/KNOWS\"\n",
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        lit(&d.p("export/audit.jsonl")),
    );
    for (who, roles) in [("wes", "[\"writer\"]"), ("pat", "[\"people\"]")] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {verifier}\nrealms = [7]\nroles = {roles}\n"
        ));
    }
    text.push_str(&pki().tls_section());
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
        let _ = run_server_with_config(listener, || (Store::new(), Realm(7), Namespace(1)), cfg);
    });
    addr
}

// ─── Wire ───────────────────────────────────────────────────────────────────

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

const TYPE_ERROR: &str = "Neo.ClientError.Statement.TypeError";

/// One message, chunked, from its payload.
fn chunked(payload: &[u8]) -> Vec<u8> {
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    chunked(&payload)
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(
        pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
    ))
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

fn enc(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_value(v, &mut out).expect("encodes");
    out
}

/// A map of raw PackStream values — the only way to put a structure the
/// encoder never emits, a `Path`, inside one.
fn raw_map(pairs: &[(&str, Vec<u8>)]) -> Vec<u8> {
    assert!(pairs.len() < 16, "a tiny map");
    let mut out = vec![0xA0 | pairs.len() as u8];
    for (k, v) in pairs {
        out.extend(enc(&s(k)));
        out.extend_from_slice(v);
    }
    out
}

/// The next message: its tag and its fields, or `None` when the server has
/// closed the connection.
fn read_msg(sock: &mut impl Read) -> Option<(u8, Vec<Value>)> {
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
            let values = fields.into_iter().filter_map(|f| f.into_value().ok()).collect();
            return Some((tag, values));
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).ok()?;
        payload.extend_from_slice(&chunk);
    }
}

fn read_raw(sock: &mut impl Read) -> (u8, Vec<Value>) {
    read_msg(sock).expect("the server closed the connection")
}

/// A FAILURE's `(code, message)`.
fn failure(f: &[Value]) -> (String, String) {
    let text = |k: &str| match f.first() {
        Some(Value::Map(m)) => match m.get(k) {
            Some(Value::Str(c)) => c.clone(),
            _ => String::new(),
        },
        _ => String::new(),
    };
    (text("code"), text("message"))
}

fn connect(addr: SocketAddr) -> Stream {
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
    sock
}

/// A session of `who`.
fn session(addr: SocketAddr, who: &str) -> Stream {
    let mut sock = connect(addr);
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_raw(&mut sock).0, 0x70, "HELLO");
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    let (tag, f) = read_raw(&mut sock);
    assert_eq!(tag, 0x70, "{who} logs on: {f:?}");
    sock
}

/// RUN `q` with `params` (raw PackStream) + PULL: the records, or the
/// failure's `(code, message)` — after which the session is RESET, and must
/// come back.
fn run_raw(sock: &mut Stream, q: &str, params: &[(&str, Vec<u8>)]) -> Result<Vec<Vec<Value>>, (String, String)> {
    let mut payload = vec![0xB3, 0x10];
    payload.extend(enc(&s(q)));
    payload.extend(raw_map(params));
    payload.extend(raw_map(&[]));
    let mut b = chunked(&payload);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_raw(sock);
    if tag != 0x70 {
        assert_eq!(tag, 0x7F, "a RUN is answered SUCCESS or FAILURE");
        let refused = failure(&f);
        assert_eq!(read_raw(sock).0, 0x7E, "PULL after a failure is IGNORED");
        sock.write_all(&msg(0x0F, vec![])).expect("reset");
        assert_eq!(read_raw(sock).0, 0x70, "the session survives: RESET");
        return Err(refused);
    }
    let mut rows = Vec::new();
    loop {
        let (tag, f) = read_raw(sock);
        match tag {
            0x71 => rows.push(match f.into_iter().next() {
                Some(Value::List(l)) => l.to_vec(),
                _ => Vec::new(),
            }),
            0x70 => return Ok(rows),
            other => panic!("unexpected 0x{other:02X} while pulling {q}"),
        }
    }
}

fn ok(sock: &mut Stream, q: &str, params: &[(&str, Vec<u8>)]) -> Vec<Vec<Value>> {
    run_raw(sock, q, params).unwrap_or_else(|(c, m)| panic!("{q}: {c}: {m}"))
}

fn refused(sock: &mut Stream, q: &str, params: &[(&str, Vec<u8>)], what: &str) -> (String, String) {
    match run_raw(sock, q, params) {
        Ok(rows) => panic!("{what}: `{q}` was answered: {rows:?}"),
        Err(e) => e,
    }
}

fn int_of(rows: &[Vec<Value>]) -> u64 {
    match rows.first().and_then(|r| r.first()) {
        Some(Value::Int(i)) => *i as u64,
        other => panic!("not an id: {other:?}"),
    }
}

// ─── The entities a client might send ───────────────────────────────────────

fn node(id: u64, labels: &[&str]) -> Vec<u8> {
    enc(&Value::Node {
        id,
        labels: labels.iter().map(|l| l.to_string()).collect(),
        props: Default::default(),
    })
}

fn rel(src: u64, dst: u64) -> Vec<u8> {
    enc(&Value::Rel {
        id: 0,
        src,
        dst,
        rel_type: "KNOWS".into(),
        props: Default::default(),
    })
}

/// `UnboundRelationship`: id, type, properties, element id.
fn unbound_rel() -> Vec<u8> {
    let mut out = vec![0xB4, 0x72];
    out.extend(enc(&Value::Int(0)));
    out.extend(enc(&s("KNOWS")));
    out.extend(raw_map(&[]));
    out.extend(enc(&s("r:0")));
    out
}

/// `Path`: its nodes, its unbound relationships, and the index sequence.
fn path(a: u64, b: u64) -> Vec<u8> {
    let mut out = vec![0xB3, 0x50, 0x92];
    out.extend(node(a, &["Person"]));
    out.extend(node(b, &["Person"]));
    out.push(0x91);
    out.extend(unbound_rel());
    out.extend([0x92, 0x01, 0x01]);
    out
}

fn in_list(v: &[u8]) -> Vec<u8> {
    let mut out = vec![0x91];
    out.extend_from_slice(v);
    out
}

fn in_map(v: &[u8]) -> Vec<u8> {
    raw_map(&[("inner", v.to_vec())])
}

// ─── The tests ──────────────────────────────────────────────────────────────

#[test]
fn an_entity_sent_as_a_parameter_is_refused() {
    let d = Dirs::new("refused");
    let addr = serve(config(&d));
    let mut wes = session(addr, "wes");
    ok(
        &mut wes,
        "CREATE (ann:Person {name: 'ann'}), (bob:Person {name: 'bob'}), (vault:Secret {name: 'vault'}), \
         (ann)-[:KNOWS]->(bob), (ann)-[:GUARDS]->(vault)",
        &[],
    );
    let id_of = |sock: &mut Stream, name: &str| int_of(&ok(sock, &format!("MATCH (n {{name: '{name}'}}) RETURN id(n)"), &[]));
    let (ann, bob, vault) = (id_of(&mut wes, "ann"), id_of(&mut wes, "bob"), id_of(&mut wes, "vault"));

    // The review's shape first: pat sees only people, and a relationship it
    // made up names the vault.
    let mut pat = session(addr, "pat");
    let (code, message) = refused(
        &mut pat,
        "UNWIND $rels AS r RETURN endNode(r).name",
        &[("rels", in_list(&rel(ann, vault)))],
        "a relationship naming the hidden vault was taken as a parameter",
    );
    assert_eq!(code, TYPE_ERROR, "{message}");
    assert!(message.contains("a node, relationship or path cannot be passed as a parameter"), "{message}");

    // Every entity, bare, inside a list and inside a map.
    for (what, v) in [
        ("a node", node(vault, &["Person"])),
        ("a relationship", rel(ann, vault)),
        ("a path", path(ann, bob)),
        ("an unbound relationship", unbound_rel()),
    ] {
        for (where_, v) in [("bare", v.clone()), ("in a list", in_list(&v)), ("in a map", in_map(&v))] {
            let (code, message) = refused(&mut pat, "RETURN $p", &[("p", v)], &format!("{what}, {where_}"));
            assert_eq!(code, TYPE_ERROR, "{what}, {where_}: {message}");
            assert!(
                message.contains("a node, relationship or path cannot be passed as a parameter"),
                "{what}, {where_}: {message}"
            );
        }
    }
    // Deeper still, and beside ordinary values.
    let deep = raw_map(&[("ok", enc(&Value::Int(1))), ("xs", in_list(&in_map(&in_list(&node(vault, &[])))))]);
    let (code, _) = refused(&mut pat, "RETURN $p", &[("p", deep)], "a node three containers down");
    assert_eq!(code, TYPE_ERROR);
    // A structure the server has no value for is refused the same way, not
    // taken as the connection's end: a tag nobody defined. And a point whose
    // coordinate system there is not, 1, by what is wrong with its value.
    let nowhere = vec![0xB3, 0x58, 0x01, 0xC1, 0, 0, 0, 0, 0, 0, 0, 0, 0xC1, 0, 0, 0, 0, 0, 0, 0, 0];
    for (what, v, wants, says) in [
        ("an unknown structure", vec![0xB1, 0x5A, 0x01], TYPE_ERROR, "cannot be passed as a parameter"),
        ("a point nowhere", nowhere, "Neo.ClientError.Statement.ArgumentError", "`srid` is none of"),
    ] {
        for (where_, v) in [("bare", v.clone()), ("in a list", in_list(&v)), ("in a map", in_map(&v))] {
            let (code, message) = refused(&mut pat, "RETURN $p", &[("p", v)], &format!("{what}, {where_}"));
            assert_eq!(code, wants, "{what}, {where_}: {message}");
            assert!(message.contains(says), "{what}, {where_}: {message}");
        }
    }
    // A point there is a system for is a value, of two coordinates and of
    // three, on the session that was refused the others.
    for (srid, at) in [(7203, &[1.5, -2.0][..]), (4326, &[12.5, 55.5][..]), (9157, &[1.0, 2.0, 3.0][..])] {
        let system = Srid::from_id(srid).expect("a system there is");
        let point = Value::Point(PointValue::new(system, at).expect("a point"));
        let rows = ok(&mut pat, "RETURN $p, $l[0]", &[("p", enc(&point)), ("l", in_list(&enc(&point)))]);
        assert_eq!(rows, vec![vec![point.clone(), point]], "a point of {srid}");
    }

    // An extras map is client input too: BEGIN's is refused, and the
    // session goes on.
    let mut begin = vec![0xB1, 0x11];
    begin.extend(raw_map(&[("tx_metadata", in_map(&node(vault, &[])))]));
    pat.write_all(&chunked(&begin)).expect("begin");
    let (tag, f) = read_raw(&mut pat);
    assert_eq!(tag, 0x7F, "BEGIN with a node in its extras: {f:?}");
    assert_eq!(failure(&f).0, TYPE_ERROR);
    pat.write_all(&msg(0x0F, vec![])).expect("reset");
    assert_eq!(read_raw(&mut pat).0, 0x70, "RESET");
    // A structure sent AS a message's extras, or as RUN's parameters, is
    // refused the same way — not taken for no extras at all, which opened
    // the transaction and skipped the bookmark check.
    let with_fields = |tag: u8, fields: &[Vec<u8>]| {
        let mut out = vec![0xB0 | fields.len() as u8, tag];
        for f in fields {
            out.extend_from_slice(f);
        }
        chunked(&out)
    };
    let query = enc(&s("RETURN 1"));
    for (what, message) in [
        ("BEGIN with a node for its extras", with_fields(0x11, &[node(vault, &[])])),
        ("RUN with a path for its extras", with_fields(0x10, &[query.clone(), raw_map(&[]), path(ann, bob)])),
        ("RUN with a node for its parameters", with_fields(0x10, &[query.clone(), node(vault, &[]), raw_map(&[])])),
    ] {
        pat.write_all(&message).expect(what);
        let (tag, f) = read_raw(&mut pat);
        assert_eq!(tag, 0x7F, "{what}: {f:?}");
        let (code, message) = failure(&f);
        assert_eq!(code, TYPE_ERROR, "{what}: {message}");
        assert!(message.contains("cannot be passed as a parameter"), "{what}: {message}");
        pat.write_all(&msg(0x0F, vec![])).expect("reset");
        assert_eq!(read_raw(&mut pat).0, 0x70, "{what}: RESET");
    }
    // PULL too: its extras say how many records, and a node there is not
    // "all of them".
    let mut b = with_fields(0x10, &[query.clone(), raw_map(&[]), raw_map(&[])]);
    b.extend(with_fields(0x3F, &[node(vault, &[])]));
    pat.write_all(&b).expect("run, pull");
    assert_eq!(read_raw(&mut pat).0, 0x70, "the RUN");
    let (tag, f) = read_raw(&mut pat);
    assert_eq!(tag, 0x7F, "PULL with a node for its extras: {f:?}");
    assert_eq!(failure(&f).0, TYPE_ERROR, "{f:?}");
    pat.write_all(&msg(0x0F, vec![])).expect("reset");
    assert_eq!(read_raw(&mut pat).0, 0x70, "PULL: RESET");

    // So is HELLO's, before anything is established: refused, and closed —
    // a structure inside it, or for it.
    for (what, extras) in [
        (
            "HELLO with a relationship in its extras",
            raw_map(&[("user_agent", enc(&s("probe"))), ("routing", in_map(&rel(ann, vault)))]),
        ),
        ("HELLO with a relationship for its extras", rel(ann, vault)),
    ] {
        let mut early = connect(addr);
        early.write_all(&with_fields(0x01, &[extras])).expect("hello");
        let (tag, f) = read_raw(&mut early);
        assert_eq!(tag, 0x7F, "{what}: {f:?}");
        assert_eq!(failure(&f).0, TYPE_ERROR, "{what}: {f:?}");
        assert!(read_msg(&mut early).is_none(), "{what}: a refused HELLO ends the connection");
    }
    // And LOGON's, which is the same moment for a 5.1+ driver.
    for (what, auth) in [
        (
            "LOGON with a node in its auth map",
            raw_map(&[
                ("scheme", enc(&s("basic"))),
                ("principal", enc(&s("pat"))),
                ("credentials", enc(&s("pw"))),
                ("extra", in_map(&node(vault, &[]))),
            ]),
        ),
        ("LOGON with a node for its auth map", node(vault, &[])),
    ] {
        let mut early = connect(addr);
        early.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
        assert_eq!(read_raw(&mut early).0, 0x70, "{what}: HELLO");
        early.write_all(&with_fields(0x6A, &[auth])).expect("logon");
        let (tag, f) = read_raw(&mut early);
        assert_eq!(tag, 0x7F, "{what}: {f:?}");
        assert_eq!(failure(&f).0, TYPE_ERROR, "{what}: {f:?}");
        assert!(read_msg(&mut early).is_none(), "{what}: a refused LOGON ends the connection");
    }

    // What a client may send still arrives: maps, lists and temporal values.
    let date = enc(&Value::Date(20_684));
    let when = enc(&Value::DateTime {
        epoch_seconds: 1_787_133_600,
        nanos: 250_000_000,
        offset_seconds: 7200,
        zone: None,
    });
    let span = enc(&Value::Duration {
        months: 1,
        days: 2,
        seconds: 3,
        nanos: 4,
    });
    // The rest of the temporal set: each is a structure on the wire, and each
    // is a value a driver sends as an ordinary parameter.
    let time = Value::Time {
        nanos: 3_723_000_000_123,
        offset_seconds: -18_000,
    };
    let local_time = Value::LocalTime(3_723_000_000_000);
    let local = Value::LocalDateTime {
        epoch_seconds: 1_787_133_600,
        nanos: 5,
    };
    // The zone's offset at the instant, which the decoder resolves (ledger
    // L-2271): +02:00 in Paris in August.
    let zoned = Value::DateTime {
        epoch_seconds: 1_787_133_600,
        nanos: 0,
        offset_seconds: 7200,
        zone: Some("Europe/Paris".into()),
    };
    let rows = ok(
        &mut pat,
        "RETURN $m.k, $xs[1], $m.inner[0], $d, $t, $span, $time, $local_time, $local, $zoned",
        &[
            ("m", raw_map(&[("k", enc(&s("v"))), ("inner", in_list(&date))])),
            ("xs", enc(&Value::List(vec![Value::Int(1), Value::Int(2)].into()))),
            ("d", date.clone()),
            ("t", when),
            ("span", span),
            ("time", enc(&time)),
            ("local_time", enc(&local_time)),
            ("local", enc(&local)),
            ("zoned", enc(&zoned)),
        ],
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][0], s("v"));
    assert_eq!(rows[0][1], Value::Int(2));
    assert_eq!(rows[0][2], Value::Date(20_684));
    assert_eq!(rows[0][3], Value::Date(20_684));
    assert!(matches!(rows[0][4], Value::DateTime { epoch_seconds: 1_787_133_600, .. }), "{:?}", rows[0][4]);
    assert!(matches!(rows[0][5], Value::Duration { months: 1, days: 2, .. }), "{:?}", rows[0][5]);
    assert_eq!(rows[0][6], time, "a time with an offset");
    assert_eq!(rows[0][7], local_time, "a local time");
    assert_eq!(rows[0][8], local, "a local datetime");
    assert_eq!(rows[0][9], zoned, "a datetime with a zone id");

    // And an entity is named as a driver names one: by its element id.
    let eid = |sock: &mut Stream, name: &str| match &ok(sock, &format!("MATCH (n {{name: '{name}'}}) RETURN elementId(n)"), &[])[0][0] {
        Value::Str(e) => e.clone(),
        other => panic!("not an element id: {other:?}"),
    };
    let (ann_eid, vault_eid) = (eid(&mut wes, "ann"), eid(&mut wes, "vault"));
    let q = "MATCH (n) WHERE elementId(n) = $id RETURN n.name";
    assert_eq!(ok(&mut pat, q, &[("id", enc(&s(&ann_eid)))]), vec![vec![s("ann")]]);
    assert!(ok(&mut pat, q, &[("id", enc(&s(&vault_eid)))]).is_empty(), "the vault is hidden from pat");
    assert_eq!(ok(&mut wes, q, &[("id", enc(&s(&vault_eid)))]), vec![vec![s("vault")]]);
    // The session that sent every refused value above is intact.
    assert_eq!(ok(&mut pat, "MATCH (n) RETURN count(n)", &[]), vec![vec![Value::Int(2)]]);
}
