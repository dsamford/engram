//! A MERGE whose pattern holds a property that evaluates to null is refused
//! as Neo4j refuses it (ledger L-2528), by raw bytes over a TLS session as a
//! deployment's is: `Neo.ClientError.Statement.SemanticError`, with Neo4j's
//! words naming the key, `Cannot merge the following node because of null
//! property value for 'k'` (or `relationship`, where the null is in a
//! relationship's map), and nothing written, by the MERGE or by a clause
//! before it in the statement.
//!
//! The null comes from each place a map literal's value can come from: a
//! literal, a parameter, and a property access that reads nothing.
//!
//! A MERGE whose node or relationship takes its properties from a parameter,
//! `MERGE (n:L $m)` or `MERGE (a)-[r:R $m]->(b)`, is refused at compile time,
//! whatever the map holds, a null or none, as Neo4j refuses it and as the
//! vendored TCK's Merge1 [16] and Merge5 [27] expect:
//! `Neo.ClientError.Statement.SyntaxError`, with Neo4j's words, ``Parameter
//! maps cannot be used in `MERGE` patterns (use a literal map instead, e.g.
//! `{id: $param.id}`)``, and nothing written, by a clause before it in the
//! statement either. A CREATE takes a parameter map and writes it. The
//! canary `d3-a-merge-takes-a-parameter-map`
//! (xtask/canaries/cypher-frontend.toml) takes the parser's refusal out, and
//! the two parameter-map MERGE tests here fail.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

const SEMANTIC_ERROR: &str = "Neo.ClientError.Statement.SemanticError";
const SYNTAX_ERROR: &str = "Neo.ClientError.Statement.SyntaxError";

/// Neo4j's words for a MERGE whose properties are a parameter.
const PARAMETER_MAPS: &str =
    "Parameter maps cannot be used in `MERGE` patterns (use a literal map instead, e.g. `{id: $param.id}`)";

/// The two ends every relationship case MERGEs between.
const ENDS: &str = "CREATE (:L0 {k: 1}), (:L0 {k: 2})";
const BOTH_ENDS: &str = "MATCH (a:L0 {k: 1}), (b:L0 {k: 2})";

// ─── The server ─────────────────────────────────────────────────────────────

/// A server with authentication off and the harness's TLS, shut down when
/// dropped.
struct Server {
    host: Host,
    handle: ServerHandle,
    addr: SocketAddr,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.handle.shutdown(Duration::from_secs(10));
        let _ = self.host.shutdown(Duration::from_secs(10));
    }
}

fn serve() -> Server {
    let cfg = ServerConfig {
        security: Some(Arc::new(
            SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
        )),
        workers: 2,
        ..ServerConfig::default()
    };
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        cfg,
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the server boots");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = host.serve(listener).expect("serve");
    Server { host, handle, addr }
}

// ─── Wire ───────────────────────────────────────────────────────────────────

/// Bolt 5.4, and no other proposal.
const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

const HELLO: u8 = 0x01;
const RESET: u8 = 0x0F;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const LOGON: u8 = 0x6A;
const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
const IGNORED: u8 = 0x7E;
const FAILURE: u8 = 0x7F;

/// One message, chunked.
fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

/// The next message: its tag and its fields.
fn read_msg(sock: &mut Stream) -> (u8, Vec<Value>) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("the server closed the connection");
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
        sock.read_exact(&mut chunk).expect("the server closed the connection");
        payload.extend_from_slice(&chunk);
    }
}

/// A FAILURE's `(code, message)`.
fn failure(f: &[Value]) -> (String, String) {
    let text = |k: &str| match f.first() {
        Some(Value::Map(m)) => match m.get(k) {
            Some(Value::Str(c)) => c.clone(),
            other => panic!("a FAILURE's `{k}` is not a string: {other:?}"),
        },
        other => panic!("a FAILURE carries a metadata map: {other:?}"),
    };
    (text("code"), text("message"))
}

/// A session, logged on with scheme `none`.
fn session(server: &Server) -> Stream {
    let mut sock = engram_test_tls::stream(server.addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    assert_eq!(v, [0, 0, 4, 5], "Bolt 5.4 is picked");
    sock.write_all(&msg(HELLO, vec![Pack::Value(Value::Map(map(&[])))])).expect("hello");
    assert_eq!(read_msg(&mut sock).0, SUCCESS, "HELLO");
    sock.write_all(&msg(LOGON, vec![Pack::Value(Value::Map(map(&[("scheme", Value::Str("none".into()))])))]))
        .expect("logon");
    assert_eq!(read_msg(&mut sock).0, SUCCESS, "LOGON");
    sock
}

/// RUN `q` with `params` + PULL: its records, or the FAILURE's `(code,
/// message)`, on the RUN or the PULL, after which the session is RESET and
/// must come back.
fn run(sock: &mut Stream, q: &str, params: &[(&str, Value)]) -> Result<Vec<Vec<Value>>, (String, String)> {
    let mut b = msg(
        RUN,
        vec![
            Pack::Value(Value::Str(q.into())),
            Pack::Value(Value::Map(map(params))),
            Pack::Value(Value::Map(map(&[]))),
        ],
    );
    b.extend(msg(PULL, vec![Pack::Value(Value::Map(map(&[("n", Value::Int(-1))])))]));
    sock.write_all(&b).expect("run");
    let (tag, f) = read_msg(sock);
    let refused = match tag {
        FAILURE => {
            let refused = failure(&f);
            assert_eq!(read_msg(sock).0, IGNORED, "PULL after a failure is IGNORED");
            refused
        }
        SUCCESS => {
            let mut rows = Vec::new();
            loop {
                let (tag, f) = read_msg(sock);
                match tag {
                    RECORD => rows.push(match f.into_iter().next() {
                        Some(Value::List(l)) => l.to_vec(),
                        other => panic!("a record's fields: {other:?}"),
                    }),
                    SUCCESS => return Ok(rows),
                    FAILURE => break failure(&f),
                    other => panic!("unexpected 0x{other:02X} while pulling {q}"),
                }
            }
        }
        other => panic!("a RUN is answered SUCCESS or FAILURE, not 0x{other:02X}: {f:?}"),
    };
    sock.write_all(&msg(RESET, vec![])).expect("reset");
    assert_eq!(read_msg(sock).0, SUCCESS, "the session survives: RESET");
    Err(refused)
}

fn ok(sock: &mut Stream, q: &str, params: &[(&str, Value)]) -> Vec<Vec<Value>> {
    run(sock, q, params).unwrap_or_else(|(c, m)| panic!("`{q}`: {c}: {m}"))
}

fn one_int(sock: &mut Stream, q: &str) -> i64 {
    match ok(sock, q, &[]).as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(n)] => *n,
            other => panic!("`{q}`: {other:?}"),
        },
        other => panic!("`{q}`: {other:?}"),
    }
}

/// The graph's nodes and relationships, counted.
fn counts(sock: &mut Stream) -> (i64, i64) {
    (
        one_int(sock, "MATCH (n) RETURN count(n)"),
        one_int(sock, "MATCH ()-[r]->() RETURN count(r)"),
    )
}

// ─── The cases ──────────────────────────────────────────────────────────────

/// A MERGE that must be refused: where its null is (`node` or
/// `relationship`), and the key that holds it.
struct Case {
    what: &'static str,
    q: String,
    params: Vec<(&'static str, Value)>,
    entity: &'static str,
    key: &'static str,
}

fn case(what: &'static str, q: &str, params: Vec<(&'static str, Value)>, entity: &'static str, key: &'static str) -> Case {
    Case { what, q: q.to_string(), params, entity, key }
}

/// Runs `c`, which must be refused with Neo4j's code and words naming its
/// key, and must leave the graph's counts as they were.
fn refused(sock: &mut Stream, c: &Case) {
    let before = counts(sock);
    let (code, message) = match run(sock, &c.q, &c.params) {
        Ok(rows) => panic!("{}: a MERGE holding a null was answered: `{}`: {rows:?}", c.what, c.q),
        Err(e) => e,
    };
    assert_eq!(code, SEMANTIC_ERROR, "{}: `{}`: {message}", c.what, c.q);
    let words = format!("Cannot merge the following {} because of null property value for '{}'", c.entity, c.key);
    assert!(message.starts_with(&words), "{}: `{}`: the message is not Neo4j's: {message}", c.what, c.q);
    assert_eq!(message.split('\'').nth(1), Some(c.key), "{}: the key named: {message}", c.what);
    assert_eq!(counts(sock), before, "{}: `{}` wrote something", c.what, c.q);
}

fn map_value(pairs: &[(&str, Value)]) -> Value {
    Value::Map(map(pairs))
}

/// The maps a MERGE by a parameter map is refused with alike: values, and a
/// null beside a value.
fn parameter_maps() -> [(&'static str, Value); 2] {
    [
        ("a map of values", map_value(&[("k", Value::Int(1))])),
        ("a map holding a null", map_value(&[("k", Value::Int(1)), ("p", Value::Null)])),
    ]
}

/// Runs `q` with `params`, a MERGE by a parameter map, which must be refused
/// at compile time with Neo4j's code and words, and must leave the graph's
/// counts as they were.
fn refused_at_compile_time(sock: &mut Stream, what: &str, q: &str, params: &[(&str, Value)]) {
    let before = counts(sock);
    let (code, message) = match run(sock, q, params) {
        Ok(rows) => panic!("{what}: a MERGE by a parameter map was answered: `{q}`: {rows:?}"),
        Err(e) => e,
    };
    assert_eq!(code, SYNTAX_ERROR, "{what}: `{q}`: {message}");
    assert!(message.starts_with(PARAMETER_MAPS), "{what}: `{q}`: the message is not Neo4j's: {message}");
    assert_eq!(counts(sock), before, "{what}: `{q}` wrote something");
}

// ─── The tests ──────────────────────────────────────────────────────────────

#[test]
fn a_node_merge_holding_a_null_is_refused_naming_its_key() {
    let server = serve();
    let mut s = session(&server);
    ok(&mut s, ENDS, &[]);
    for c in [
        case("a literal", "MERGE (n:L {k: null})", vec![], "node", "k"),
        case("a literal on the start", "MERGE ({k: null})", vec![], "node", "k"),
        case("a parameter", "MERGE (n:L {k: $p})", vec![("p", Value::Null)], "node", "k"),
        case("a property access on a map", "WITH {p: 1} AS x MERGE (n:L {k: x.k})", vec![], "node", "k"),
        case("a property access on a node", "MATCH (a:L0 {k: 1}) MERGE (n:L {k: a.p})", vec![], "node", "k"),
        case("the null entry, not the first", "MERGE (n:L {k: 1, p: null})", vec![], "node", "p"),
        case(
            "the node a relationship's hop ends at",
            &format!("{BOTH_ENDS} MERGE (a)-[r:R]->(n:L {{k: null}})"),
            vec![],
            "node",
            "k",
        ),
    ] {
        refused(&mut s, &c);
    }
    // The control: the same MERGE with a value writes, and is counted.
    let (nodes, rels) = counts(&mut s);
    ok(&mut s, "MERGE (n:L {k: $p})", &[("p", Value::Int(1))]);
    assert_eq!(counts(&mut s), (nodes + 1, rels), "a MERGE with a value creates its node");
}

#[test]
fn a_relationship_merge_holding_a_null_is_refused_naming_its_key() {
    let server = serve();
    let mut s = session(&server);
    ok(&mut s, ENDS, &[]);
    for c in [
        case("a literal", &format!("{BOTH_ENDS} MERGE (a)-[r:R {{k: null}}]->(b)"), vec![], "relationship", "k"),
        case(
            "a parameter",
            &format!("{BOTH_ENDS} MERGE (a)-[r:R {{k: $p}}]->(b)"),
            vec![("p", Value::Null)],
            "relationship",
            "k",
        ),
        case(
            "a property access on a map",
            &format!("{BOTH_ENDS} WITH a, b, {{p: 1}} AS x MERGE (a)-[r:R {{k: x.k}}]->(b)"),
            vec![],
            "relationship",
            "k",
        ),
        case(
            "a property access on a node",
            &format!("{BOTH_ENDS} MERGE (a)-[r:R {{k: b.p}}]->(b)"),
            vec![],
            "relationship",
            "k",
        ),
        case(
            "the null entry, not the first",
            &format!("{BOTH_ENDS} MERGE (a)-[r:R {{k: 1, p: null}}]->(b)"),
            vec![],
            "relationship",
            "p",
        ),
    ] {
        refused(&mut s, &c);
    }
    // The control: the same MERGE with a value writes, and is counted.
    let (nodes, rels) = counts(&mut s);
    ok(&mut s, &format!("{BOTH_ENDS} MERGE (a)-[r:R {{k: $p}}]->(b)"), &[("p", Value::Int(1))]);
    assert_eq!(counts(&mut s), (nodes, rels + 1), "a MERGE with a value creates its relationship");
}

/// `MERGE (n:L $m)`: refused at compile time whatever `m` holds, a CREATE
/// before it in the statement leaving nothing behind, and before its
/// parameters are read: one it was not sent is refused as well.
#[test]
fn a_node_merge_by_a_parameter_map_is_refused_as_a_syntax_error() {
    let server = serve();
    let mut s = session(&server);
    ok(&mut s, ENDS, &[]);
    for (holds, m) in parameter_maps() {
        for (what, q) in [
            ("a node", "MERGE (n:L $m)".to_string()),
            ("a node, after a create", "CREATE (:L0) WITH 1 AS one MERGE (n:L $m)".to_string()),
            ("the node a relationship's hop ends at", format!("{BOTH_ENDS} MERGE (a)-[r:R]->(n:L $m)")),
        ] {
            refused_at_compile_time(&mut s, &format!("{what}, {holds}"), &q, &[("m", m.clone())]);
        }
    }
    refused_at_compile_time(&mut s, "a node, its map not sent", "MERGE (n:L $m)", &[]);
    assert_eq!(counts(&mut s), (2, 0), "the two ends stand, and nothing else");
}

/// `MERGE (a)-[r:R $m]->(b)`: refused at compile time whatever `m` holds, a
/// CREATE before it in the statement leaving nothing behind, and before its
/// parameters are read: one it was not sent is refused as well.
#[test]
fn a_relationship_merge_by_a_parameter_map_is_refused_as_a_syntax_error() {
    let server = serve();
    let mut s = session(&server);
    ok(&mut s, ENDS, &[]);
    for (holds, m) in parameter_maps() {
        for (what, q) in [
            ("a relationship", format!("{BOTH_ENDS} MERGE (a)-[r:R $m]->(b)")),
            ("a relationship, after its ends' create", "CREATE (a:L0), (b:L0) MERGE (a)-[r:R $m]->(b)".to_string()),
            ("a relationship and its ends", "MERGE (a:L0)-[r:R $m]->(b:L0)".to_string()),
        ] {
            refused_at_compile_time(&mut s, &format!("{what}, {holds}"), &q, &[("m", m.clone())]);
        }
    }
    refused_at_compile_time(
        &mut s,
        "a relationship, its map not sent",
        &format!("{BOTH_ENDS} MERGE (a)-[r:R $m]->(b)"),
        &[],
    );
    assert_eq!(counts(&mut s), (2, 0), "the two ends stand, and nothing else");
}

/// The control: a CREATE takes a parameter map, as Neo4j's does, and writes
/// its properties.
#[test]
fn a_create_by_a_parameter_map_still_writes() {
    let server = serve();
    let mut s = session(&server);
    ok(&mut s, "CREATE (n:L $m)", &[("m", map_value(&[("k", Value::Int(1))]))]);
    assert_eq!(counts(&mut s), (1, 0), "a CREATE by a parameter map creates its node");
    assert_eq!(one_int(&mut s, "MATCH (n:L {k: 1}) RETURN count(n)"), 1, "with the map's properties");
}

/// A CREATE earlier in the statement leaves nothing behind: the statement is
/// refused whole.
#[test]
fn a_create_before_a_refused_merge_leaves_nothing_behind() {
    let server = serve();
    let mut s = session(&server);
    assert_eq!(counts(&mut s), (0, 0), "a new graph");
    for c in [
        case("a node, after a create", "CREATE (:L0) WITH 1 AS one MERGE (n:L {k: null})", vec![], "node", "k"),
        case(
            "a node by a parameter, after a create",
            "CREATE (:L0) WITH 1 AS one MERGE (n:L {k: $p})",
            vec![("p", Value::Null)],
            "node",
            "k",
        ),
        case(
            "a relationship, after its ends' create",
            "CREATE (a:L0), (b:L0) MERGE (a)-[r:R {k: null}]->(b)",
            vec![],
            "relationship",
            "k",
        ),
    ] {
        refused(&mut s, &c);
    }
    assert_eq!(counts(&mut s), (0, 0), "nothing the refused statements created stands");
}
