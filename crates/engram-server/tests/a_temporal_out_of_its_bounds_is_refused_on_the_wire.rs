#![allow(clippy::disallowed_methods)]
//! What a client receives when a temporal it sends has a field no calendar
//! or clock has (ledger L-2271), by raw bytes over a TLS session, as a
//! deployment's is.
//!
//! The request fails with `Neo.ClientError.Statement.ArgumentError`, naming
//! the structure and the field, and the session answers after RESET: the
//! message was read whole. It is the code the same value gets when its
//! constructor refuses it in a statement. Before authentication the FAILURE
//! ends the connection, as any refused HELLO does. A MALFORMED structure (a
//! wrong field count) is not this: the peer is not speaking the protocol,
//! and the connection closes with no FAILURE, as before.
//!
//! A temporal in bounds passes, and a zone id is resolved: a zoned DateTime
//! reads back at its zone's wall clock. Neo4j's own wire answer to an
//! out-of-bounds structure is not measured: its drivers validate before they
//! send.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack, encode_value};
use engram_cypher::Value;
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
            "engram-srv-temporal-bounds-{tag}-{}-{}",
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

// ─── The temporals a client might send ───────────────────────────────────────

const ARGUMENT_ERROR: &str = "Neo.ClientError.Statement.ArgumentError";

const DATE: u8 = 0x44;
const TIME: u8 = 0x54;
const LOCAL_TIME: u8 = 0x74;
const DATETIME: u8 = 0x49;
const DATETIME_ZONE: u8 = 0x69;
const LOCAL_DATETIME: u8 = 0x64;
const DURATION: u8 = 0x45;

fn int(i: i64) -> Vec<u8> {
    enc(&Value::Int(i))
}

fn structure(tag: u8, fields: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0xB0 | fields.len() as u8, tag];
    for f in fields {
        out.extend_from_slice(f);
    }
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

/// RUN `q` + PULL, which fails at one or the other: the FAILURE's `(code,
/// message)`. The session is RESET after, and must come back.
fn fails(sock: &mut Stream, q: &str) -> (String, String) {
    let mut payload = vec![0xB3, 0x10];
    payload.extend(enc(&s(q)));
    payload.extend(raw_map(&[]));
    payload.extend(raw_map(&[]));
    let mut b = chunked(&payload);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let mut refused = None;
    for _ in 0..2 {
        let (tag, f) = read_raw(sock);
        match tag {
            0x7F => refused = Some(failure(&f)),
            0x70 | 0x7E => {}
            other => panic!("unexpected 0x{other:02X} answering {q}"),
        }
    }
    sock.write_all(&msg(0x0F, vec![])).expect("reset");
    assert_eq!(read_raw(sock).0, 0x70, "the session survives: RESET");
    refused.unwrap_or_else(|| panic!("`{q}` was answered"))
}

/// Every out-of-bounds structure: what it is, its bytes, the field named.
fn out_of_bounds() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let day = 86_400_000_000_000i64;
    vec![
        ("a date past its years", structure(DATE, &[int(365_241_780_472)]), "days"),
        ("a date of i64::MIN days", structure(DATE, &[int(i64::MIN)]), "days"),
        ("a time of two days", structure(TIME, &[int(2 * day), int(0)]), "nanoseconds"),
        ("a time of -1 nanoseconds", structure(TIME, &[int(-1), int(0)]), "nanoseconds"),
        ("a time at an offset of 100 hours", structure(TIME, &[int(0), int(360_000)]), "tz_offset_seconds"),
        ("a time at an offset past 32 bits", structure(TIME, &[int(0), int(1 << 40)]), "tz_offset_seconds"),
        ("a local time of a day", structure(LOCAL_TIME, &[int(day)]), "nanoseconds"),
        ("a datetime of i64::MAX seconds", structure(DATETIME, &[int(i64::MAX), int(0), int(0)]), "seconds"),
        ("a datetime of a billion nanoseconds", structure(DATETIME, &[int(0), int(1_000_000_000), int(0)]), "nanoseconds"),
        ("a datetime of -1 nanoseconds", structure(DATETIME, &[int(0), int(-1), int(0)]), "nanoseconds"),
        ("a datetime at an offset of i32::MIN", structure(DATETIME, &[int(0), int(0), int(i64::from(i32::MIN))]), "tz_offset_seconds"),
        ("a datetime at an offset of 18:00:01", structure(DATETIME, &[int(0), int(0), int(64_801)]), "tz_offset_seconds"),
        ("a datetime in a zone that is none", structure(DATETIME_ZONE, &[int(0), int(0), enc(&s("Nowhere/City"))]), "tz_id"),
        ("a datetime in a zone with no name", structure(DATETIME_ZONE, &[int(0), int(0), enc(&s(""))]), "tz_id"),
        ("a zoned datetime past its years", structure(DATETIME_ZONE, &[int(i64::MIN), int(0), enc(&s("Europe/Paris"))]), "seconds"),
        ("a local datetime past its years", structure(LOCAL_DATETIME, &[int(31_556_889_832_780_800), int(0)]), "seconds"),
        ("a local datetime of 2^40 nanoseconds", structure(LOCAL_DATETIME, &[int(0), int(1 << 40)]), "nanoseconds"),
        ("a duration of i64::MAX months", structure(DURATION, &[int(i64::MAX), int(0), int(0), int(0)]), "months"),
        ("a duration of too many days", structure(DURATION, &[int(0), int(106_751_991_167_301), int(0), int(0)]), "days"),
        ("a duration whose carry is past it", structure(DURATION, &[int(0), int(0), int(i64::MAX), int(1_000_000_000)]), "seconds"),
    ]
}

// ─── The tests ───────────────────────────────────────────────────────────────

#[test]
fn a_temporal_out_of_its_bounds_is_refused_and_the_session_goes_on() {
    let d = Dirs::new("refused");
    let addr = serve(config(&d));
    let mut wes = session(addr, "wes");

    // Bare in the parameters, inside a list and inside a map: a FAILURE that
    // names the field, and (inside `refused`) a session that RESETs.
    for (what, bytes, field) in out_of_bounds() {
        for (where_, v) in [("bare", bytes.clone()), ("in a list", in_list(&bytes)), ("in a map", in_map(&bytes))] {
            let (code, message) = refused(&mut wes, "RETURN $p", &[("p", v)], &format!("{what}, {where_}"));
            assert_eq!(code, ARGUMENT_ERROR, "{what}, {where_}: {message}");
            assert!(
                message.contains("is out of a temporal's bounds") && message.contains(&format!("`{field}`")),
                "{what}, {where_}: {message}"
            );
        }
    }
    // What the FAILURE shows of a zone id is the characters an id is made of.
    let odd = structure(DATETIME_ZONE, &[int(0), int(0), enc(&s("No\nwhere/<City>"))]);
    let (_, message) = refused(&mut wes, "RETURN $p", &[("p", odd)], "a zone id of odd characters");
    assert!(message.contains("`No?where/?City?`"), "{message}");

    // ONE VALUE REFUSED TWO WAYS CARRIES ONE CODE: the same date, time and
    // duration by their constructors in a statement.
    for q in [
        "RETURN date({year: 1000000000, month: 1, day: 1})",
        "RETURN localtime({hour: 24})",
        "RETURN duration({days: 106751991167301})",
    ] {
        let (code, message) = fails(&mut wes, q);
        assert_eq!(code, ARGUMENT_ERROR, "{q}: {message}");
        assert!(message.contains("out of a temporal's bounds"), "{q}: {message}");
    }

    // An extras map is client input too: BEGIN's is refused, and the
    // session goes on.
    let mut begin = vec![0xB1, 0x11];
    begin.extend(raw_map(&[("tx_metadata", in_map(&structure(DATE, &[int(i64::MAX)])))]));
    wes.write_all(&chunked(&begin)).expect("begin");
    let (tag, f) = read_raw(&mut wes);
    assert_eq!(tag, 0x7F, "BEGIN with a date past its years in its extras: {f:?}");
    assert_eq!(failure(&f).0, ARGUMENT_ERROR);
    wes.write_all(&msg(0x0F, vec![])).expect("reset");
    assert_eq!(read_raw(&mut wes).0, 0x70, "RESET");
    assert_eq!(format!("{:?}", ok(&mut wes, "RETURN 1", &[])), "[[Int(1)]]", "the session answers");
}

/// A temporal in bounds passes, and reads as the engine's own constructor
/// would have built it. The zoned line is Neo4j's text for that instant in
/// that zone; the durations are Neo4j's text for the same durations by its
/// constructor (measured).
#[test]
fn a_temporal_in_bounds_passes_and_a_zone_id_is_resolved() {
    let d = Dirs::new("passes");
    let addr = serve(config(&d));
    let mut wes = session(addr, "wes");
    let paris = structure(DATETIME_ZONE, &[int(1_767_258_000), int(0), enc(&s("Europe/Paris"))]);
    let rows = ok(&mut wes, "RETURN toString($p) AS t, $p.hour AS h, $p.offset AS o, $p AS back", &[("p", paris.clone())]);
    assert_eq!(
        rows,
        [vec![
            s("2026-01-01T10:00:00+01:00[Europe/Paris]"),
            Value::Int(10),
            s("+01:00"),
            Value::DateTime {
                epoch_seconds: 1_767_258_000,
                nanos: 0,
                offset_seconds: 3600,
                zone: Some("Europe/Paris".into()),
            },
        ]],
        "a zoned DateTime parameter"
    );
    // Stored and read again: the same text.
    ok(&mut wes, "CREATE (:When {at: $p})", &[("p", paris)]);
    assert_eq!(
        ok(&mut wes, "MATCH (w:When) RETURN toString(w.at) AS t, w.at.hour AS h", &[]),
        [vec![s("2026-01-01T10:00:00+01:00[Europe/Paris]"), Value::Int(10)]]
    );
    for (fields, text) in [
        ([0, 0, 0, 5_000_000_000], "PT5S"),
        ([0, 0, 0, -1_500_000_000], "PT-1.5S"),
        ([0, 0, 3, -1], "PT2.999999999S"),
        ([14, 3, 1, 5_000_000_000], "P1Y2M3DT6S"),
    ] {
        let v = structure(DURATION, &fields.map(int));
        assert_eq!(ok(&mut wes, "RETURN toString($p)", &[("p", v)]), [vec![s(text)]], "{fields:?}");
    }
    // Every kind at a bound of its own.
    let day = 86_400_000_000_000i64;
    for (what, v, q, want) in [
        ("the last date", structure(DATE, &[int(365_241_780_471)]), "RETURN $p.year", Value::Int(999_999_999)),
        ("the first date", structure(DATE, &[int(-365_243_219_162)]), "RETURN $p.year", Value::Int(-999_999_999)),
        ("the last nanosecond of a day", structure(LOCAL_TIME, &[int(day - 1)]), "RETURN toString($p)", s("23:59:59.999999999")),
        ("a time at +18:00", structure(TIME, &[int(0), int(64_800)]), "RETURN toString($p)", s("00:00:00+18:00")),
        ("a datetime at -18:00", structure(DATETIME, &[int(0), int(999_999_999), int(-64_800)]), "RETURN $p.offset", s("-18:00")),
        ("the last local second", structure(LOCAL_DATETIME, &[int(31_556_889_832_780_799), int(0)]), "RETURN $p.year", Value::Int(999_999_999)),
    ] {
        assert_eq!(ok(&mut wes, q, &[("p", v)]), [vec![want]], "{what}");
    }
}

/// Before authentication a refused structure ends the connection, after
/// its FAILURE: no session is open to go on with.
#[test]
fn before_authentication_the_refusal_ends_the_connection() {
    let d = Dirs::new("preauth");
    let addr = serve(config(&d));
    let mut sock = connect(addr);
    let mut hello = vec![0xB1, 0x01];
    hello.extend(raw_map(&[("user_agent", enc(&s("probe/1"))), ("when", structure(DATE, &[int(i64::MAX)]))]));
    sock.write_all(&chunked(&hello)).expect("hello");
    let (tag, f) = read_raw(&mut sock);
    assert_eq!(tag, 0x7F, "HELLO carrying a date past its years: {f:?}");
    let (code, message) = failure(&f);
    assert_eq!(code, ARGUMENT_ERROR, "{message}");
    assert!(message.contains("`days`"), "{message}");
    assert!(read_msg(&mut sock).is_none(), "the connection ends");
}

/// A MALFORMED structure is not an out-of-bounds one: a DATE of two fields
/// is a peer not speaking the protocol, and the connection closes with no
/// FAILURE, as it did.
#[test]
fn a_malformed_structure_still_closes_the_connection() {
    let d = Dirs::new("malformed");
    let addr = serve(config(&d));
    let mut wes = session(addr, "wes");
    let mut payload = vec![0xB3, 0x10];
    payload.extend(enc(&s("RETURN $p")));
    payload.extend(raw_map(&[("p", structure(DATE, &[int(1), int(2)]))]));
    payload.extend(raw_map(&[]));
    wes.write_all(&chunked(&payload)).expect("run");
    assert!(read_msg(&mut wes).is_none(), "a malformed structure is answered by closing the connection");
}
