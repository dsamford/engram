//! Every refusal of a statement a client can provoke is sent with the Neo4j
//! status code it is sent with today, by raw bytes over a TLS session as a
//! deployment's is: each arm of the match that turns a statement's
//! `engram_graph::RunError` into a FAILURE's code, and the parse path before
//! it. The test pins what is sent, so that moving the match changes nothing
//! a client sees.
//!
//! Provoked here, by arm:
//!
//! * a statement that does not parse: `Neo.ClientError.Statement.SyntaxError`;
//! * `Unsupported`, an index type there is nothing to build for:
//!   `Neo.ClientError.Statement.NotSupported`;
//! * `Semantic`, a MERGE holding a null: `Neo.ClientError.Statement.SemanticError`;
//! * `Eval`, a division by a zero parameter: `Neo.ClientError.Statement.ArithmeticError`;
//! * the type check, a boolean parameter added to a number: `Neo.ClientError.Statement.SyntaxError`;
//! * `Eval`, a boolean out of a map added to a number, which the type check
//!   cannot see: `Neo.ClientError.Statement.TypeError`;
//! * `Eval`, the first -1 characters of a text: `Neo.ClientError.Statement.ArgumentError`;
//! * `Eval`, a pattern that is none: `Neo.ClientError.Statement.SemanticError`;
//! * `NoFunction` and `NoProcedure`, names nobody has: `Neo.ClientError.Statement.SyntaxError`
//!   and `Neo.ClientError.Procedure.ProcedureNotFound`;
//! * `Graph(NotStorable)`, a map as a property: `Neo.ClientError.Statement.TypeError`;
//! * `Eval(Unavailable)`, an embedding provider that cannot answer:
//!   `Neo.TransientError.General.ProviderUnavailable`;
//! * `Graph(StillConnected)`, a DELETE of a node that still has a
//!   relationship: `Neo.ClientError.Schema.ConstraintValidationFailed`;
//! * `Graph(SchemaRefused)` of a DROP of an index or a constraint there is none of:
//!   `Neo.DatabaseError.Schema.IndexDropFailed` and `ConstraintDropFailed`;
//! * `Graph` of any other kind, an index option there is none of:
//!   `Neo.ClientError.Statement.ExecutionFailed`;
//! * `Graph(TransactionType)`, a schema statement after a write in one
//!   transaction: `Neo.ClientError.Transaction.ForbiddenDueToTransactionType`;
//! * `Graph(SchemaRefused)`, each of the catalogue's five codes:
//!   `Neo.ClientError.Schema.EquivalentSchemaRuleAlreadyExists`,
//!   `IndexWithNameAlreadyExists`, `IndexAlreadyExists`,
//!   `ConstraintWithNameAlreadyExists` and `ConstraintAlreadyExists`;
//! * `Graph(ConstraintViolation)`, on a schema statement and on a write:
//!   `Neo.ClientError.Schema.ConstraintCreationFailed` and
//!   `Neo.ClientError.Schema.ConstraintValidationFailed`;
//! * `Graph(SnapshotViewsHeld)`, a transaction past the views its graph
//!   keeps: `Neo.TransientError.Transaction.MaximumTransactionLimitReached`;
//! * `StatementMemory`, a statement past its share of a full statement pool:
//!   `Neo.TransientError.General.MemoryPoolOutOfMemoryError`;
//! * `Forbidden`, a filter on a property the session is denied:
//!   `Neo.ClientError.Security.Forbidden`;
//! * `HintRefused`, a planner hint naming an index the graph does not hold,
//!   and one whose label its MATCH does not give the variable:
//!   `Neo.ClientError.Schema.IndexNotFound` and
//!   `Neo.ClientError.Statement.SyntaxError`.
//!
//! Not provoked, and why:
//!
//! * `Graph(TxnConflict)`: an autocommit statement is run again on a lost
//!   race, and is refused only when it loses every attempt, which no client
//!   can arrange; engram-bolt's
//!   `a_broken_constraint_or_an_outlasted_rerun_carries_neo4js_code` pins it
//!   in process, with its race hook and no re-runs;
//! * `Graph(LogRewritten)`: a change feed's read refused only when a history
//!   purge rewrites the log under every attempt to read it;
//! * `Graph(ColumnsChanged)`, its writes not published: refused only when the
//!   encrypted properties change under every attempt to read the feed;
//! * `StoppedForMemory`: the server's memory reclaim stops the statement,
//!   which needs the process's own memory past its high water mark; it shares
//!   its arm, and its code, with `StatementMemory`, provoked here;
//! * `StoppedTooOften`: the reclaim's third stop of a statement in a minute;
//! * `Saturated`: a stage's internal signal, answered inside the engine;
//! * `Cancelled`, `MemoryPressure` and `StoppedTooOften`: the handler answers
//!   them before the match, by the stop's reason and with the time to retry
//!   after, so the match's arms for them are never reached from a statement.
//!
//! The memory case sets the process's statement pool, which every statement
//! in this binary is metered against, so the tests run one at a time.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_graph::embed::{EmbedError, Embedded, Embedder};
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

// ─── The server ─────────────────────────────────────────────────────────────

/// A server with the harness's TLS, shut down when dropped.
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

fn serve_with(cfg: ServerConfig) -> Server {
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

/// Authentication off.
fn unauthenticated() -> ServerConfig {
    ServerConfig {
        security: Some(Arc::new(
            SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
        )),
        workers: 2,
        ..ServerConfig::default()
    }
}

fn serve() -> Server {
    serve_with(unauthenticated())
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
const BEGIN: u8 = 0x11;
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

fn s(v: &str) -> Value {
    Value::Str(v.into())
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

/// A session, logged on with `logon`'s fields.
fn session_as(server: &Server, logon: &[(&str, Value)]) -> Stream {
    let mut sock = engram_test_tls::stream(server.addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    assert_eq!(v, [0, 0, 4, 5], "Bolt 5.4 is picked");
    sock.write_all(&msg(HELLO, vec![Pack::Value(Value::Map(map(&[])))])).expect("hello");
    assert_eq!(read_msg(&mut sock).0, SUCCESS, "HELLO");
    sock.write_all(&msg(LOGON, vec![Pack::Value(Value::Map(map(logon)))])).expect("logon");
    let (tag, f) = read_msg(&mut sock);
    assert_eq!(tag, SUCCESS, "LOGON: {f:?}");
    sock
}

/// A session, logged on with scheme `none`.
fn session(server: &Server) -> Stream {
    session_as(server, &[("scheme", s("none"))])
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

/// Runs `q`, which must be refused with `code`.
fn refused_with(sock: &mut Stream, what: &str, q: &str, params: &[(&str, Value)], code: &str) {
    match run(sock, q, params) {
        Ok(rows) => panic!("{what}: `{q}` was answered: {rows:?}"),
        Err((sent, message)) => assert_eq!(sent, code, "{what}: `{q}`: {message}"),
    }
}

/// BEGIN an explicit transaction.
fn begin(sock: &mut Stream) {
    sock.write_all(&msg(BEGIN, vec![Pack::Value(Value::Map(map(&[])))])).expect("begin");
    let (tag, f) = read_msg(sock);
    assert_eq!(tag, SUCCESS, "BEGIN: {f:?}");
}

// ─── The parse path ─────────────────────────────────────────────────────────

#[test]
fn a_statement_that_does_not_parse_is_a_syntax_error() {
    let _serial = serial();
    let server = serve();
    let mut sock = session(&server);
    for q in ["RETURN (", "MATCH (n:L RETURN n", "CREATE (:L {k: })"] {
        refused_with(&mut sock, "a statement that does not parse", q, &[], "Neo.ClientError.Statement.SyntaxError");
    }
}

// ─── The engine's refusals ──────────────────────────────────────────────────

#[test]
fn the_engines_refusals_each_carry_their_code() {
    let _serial = serial();
    let server = serve();
    let mut sock = session(&server);
    ok(&mut sock, "CREATE (:L0 {k: 1})-[:R]->(:L0 {k: 2}), (:L {k: 1})", &[]);
    refused_with(
        &mut sock,
        "Unsupported: an index type with nothing to build",
        "CREATE LOOKUP INDEX FOR (n) ON EACH labels(n)",
        &[],
        "Neo.ClientError.Statement.NotSupported",
    );
    refused_with(
        &mut sock,
        "Semantic: a MERGE holding a null",
        "MERGE (n:L {k: null})",
        &[],
        "Neo.ClientError.Statement.SemanticError",
    );
    refused_with(
        &mut sock,
        "Eval: a division by zero",
        "RETURN 1 / $z AS r",
        &[("z", Value::Int(0))],
        "Neo.ClientError.Statement.ArithmeticError",
    );
    refused_with(
        &mut sock,
        "the type check: a boolean added to a number",
        "RETURN 1 + $z AS r",
        &[("z", Value::Bool(true))],
        "Neo.ClientError.Statement.SyntaxError",
    );
    refused_with(
        &mut sock,
        "Eval: a boolean out of a map added to a number",
        "WITH {v: $z} AS m RETURN 1 + m.v AS r",
        &[("z", Value::Bool(true))],
        "Neo.ClientError.Statement.TypeError",
    );
    for (what, q, z, code) in [
        ("Eval: a text's first -1 characters", "RETURN left('a', $z) AS r", Value::Int(-1), "Statement.ArgumentError"),
        ("Eval: a pattern that is none", "RETURN 'a' =~ $z AS r", Value::Str("[".into()), "Statement.SemanticError"),
        ("NoFunction", "RETURN nobody_has_it($z) AS r", Value::Int(1), "Statement.SyntaxError"),
        ("NoProcedure", "CALL nobody.hasIt($z)", Value::Int(1), "Procedure.ProcedureNotFound"),
        ("Graph: a map as a property", "CREATE (:L {m: $z})", Value::Map(map(&[])), "Statement.TypeError"),
        ("Eval: a function of APOC's", "RETURN apoc.text.join($z, ',') AS r", Value::Int(1), "Procedure.ProcedureCallFailed"),
    ] {
        refused_with(&mut sock, what, q, &[("z", z)], &format!("Neo.ClientError.{code}"));
    }
    refused_with(
        &mut sock,
        "Graph: a DROP of an index there is none of",
        "DROP INDEX nobody_has_it",
        &[],
        "Neo.DatabaseError.Schema.IndexDropFailed",
    );
    refused_with(
        &mut sock,
        "Graph: a DROP of a constraint there is none of",
        "DROP CONSTRAINT nobody_has_it",
        &[],
        "Neo.DatabaseError.Schema.ConstraintDropFailed",
    );
    refused_with(
        &mut sock,
        "Graph: an index option there is none of",
        "CREATE VECTOR INDEX v FOR (n:L) ON (n.e) OPTIONS {indexConfig: {`vector.colour`: 1}}",
        &[],
        "Neo.ClientError.Statement.ExecutionFailed",
    );
    refused_with(
        &mut sock,
        "Graph: a DELETE of a node that has a relationship",
        "MATCH (n:L0 {k: 1}) DELETE n",
        &[],
        "Neo.ClientError.Schema.ConstraintValidationFailed",
    );
    refused_with(
        &mut sock,
        "HintRefused: an index the graph does not hold",
        "MATCH (n:L) USING INDEX n:L(k) WHERE n.k = 1 RETURN n.k",
        &[],
        "Neo.ClientError.Schema.IndexNotFound",
    );
    refused_with(
        &mut sock,
        "Graph: a wait for an index there is none of",
        "CALL db.awaitIndex('nobody_has_it', 1)",
        &[],
        "Neo.ClientError.Schema.IndexNotFound",
    );
    refused_with(
        &mut sock,
        "HintRefused: a label the MATCH does not give the variable",
        "MATCH (n:L) USING INDEX n:L0(k) WHERE n.k = 1 RETURN n.k",
        &[],
        "Neo.ClientError.Statement.SyntaxError",
    );
    // A schema statement after a write, in one explicit transaction; the
    // RESET after the refusal ends the transaction.
    begin(&mut sock);
    ok(&mut sock, "CREATE (:L {k: 2})", &[]);
    refused_with(
        &mut sock,
        "Graph(TransactionType): a schema statement after a write",
        "CREATE INDEX FOR (n:L) ON (n.p)",
        &[],
        "Neo.ClientError.Transaction.ForbiddenDueToTransactionType",
    );
    // The control: the session answers, and nothing refused was written.
    assert_eq!(ok(&mut sock, "MATCH (n) RETURN count(n) AS c", &[]), vec![vec![Value::Int(3)]]);
}

#[test]
fn schema_refusals_carry_the_catalogues_codes() {
    let _serial = serial();
    let server = serve();
    let mut sock = session(&server);
    ok(&mut sock, "CREATE INDEX i FOR (n:L) ON (n.k)", &[]);
    ok(&mut sock, "CREATE CONSTRAINT c FOR (n:L0) REQUIRE n.k IS UNIQUE", &[]);
    ok(&mut sock, "CREATE CONSTRAINT t FOR (n:L1) REQUIRE n.k IS :: INTEGER", &[]);
    ok(&mut sock, "CREATE CONSTRAINT u FOR ()-[r:R]-() REQUIRE r.k IS :: INTEGER", &[]);
    for (what, q, code) in [
        (
            "another type for a node's property",
            "CREATE CONSTRAINT FOR (n:L1) REQUIRE n.k IS :: STRING",
            "Neo.ClientError.Schema.ConstraintAlreadyExists",
        ),
        (
            "another type for a relationship's property",
            "CREATE CONSTRAINT FOR ()-[r:R]-() REQUIRE r.k IS :: STRING",
            "Neo.ClientError.Schema.ConstraintAlreadyExists",
        ),
        (
            "a type no constraint takes, of a node's property",
            "CREATE CONSTRAINT FOR (n:L1) REQUIRE n.m IS :: LIST<INTEGER>",
            "Neo.ClientError.Statement.SyntaxError",
        ),
        (
            "a type no constraint takes, of a relationship's property",
            "CREATE CONSTRAINT FOR ()-[r:R]-() REQUIRE r.m IS :: ANY",
            "Neo.ClientError.Statement.SyntaxError",
        ),
        (
            "the same index under the same name",
            "CREATE INDEX i FOR (n:L) ON (n.k)",
            "Neo.ClientError.Schema.EquivalentSchemaRuleAlreadyExists",
        ),
        (
            "another index under an index's name",
            "CREATE INDEX i FOR (n:L) ON (n.p)",
            "Neo.ClientError.Schema.IndexWithNameAlreadyExists",
        ),
        (
            "the same index under another name",
            "CREATE INDEX j FOR (n:L) ON (n.k)",
            "Neo.ClientError.Schema.IndexAlreadyExists",
        ),
        (
            "an index under a constraint's name",
            "CREATE INDEX c FOR (n:L) ON (n.m)",
            "Neo.ClientError.Schema.ConstraintWithNameAlreadyExists",
        ),
        (
            "the same constraint under another name",
            "CREATE CONSTRAINT d FOR (n:L0) REQUIRE n.k IS UNIQUE",
            "Neo.ClientError.Schema.ConstraintAlreadyExists",
        ),
    ] {
        refused_with(&mut sock, what, q, &[], code);
    }
    ok(&mut sock, "CREATE (:L0 {k: 1})", &[]);
    refused_with(
        &mut sock,
        "a write the constraint refuses",
        "CREATE (:L0 {k: 1})",
        &[],
        "Neo.ClientError.Schema.ConstraintValidationFailed",
    );
    ok(&mut sock, "CREATE (:L {m: 1}), (:L {m: 1})", &[]);
    refused_with(
        &mut sock,
        "a constraint the data breaks",
        "CREATE CONSTRAINT e FOR (n:L) REQUIRE n.m IS UNIQUE",
        &[],
        "Neo.ClientError.Schema.ConstraintCreationFailed",
    );
}

/// Past `engram_graph::SNAPSHOT_VIEWS_MAX` views of its transactions'
/// snapshots a graph refuses the next transaction's read.
#[test]
fn a_transaction_past_the_views_its_graph_keeps_is_maximum_transaction_limit_reached() {
    let _serial = serial();
    let server = serve();
    let mut writer = session(&server);
    ok(&mut writer, "CREATE (:L {k: 1})", &[]);
    let mut txns: Vec<Stream> = (0..=engram_graph::SNAPSHOT_VIEWS_MAX)
        .map(|_| {
            let mut sock = session(&server);
            begin(&mut sock);
            sock
        })
        .collect();
    ok(&mut writer, "CREATE (:L {k: 2})", &[]);
    let answers: Vec<_> = txns.iter_mut().map(|sock| run(sock, "MATCH (n:L) RETURN count(n) AS c", &[])).collect();
    drop(txns);
    let first_refused = answers.iter().find_map(|a| a.as_ref().err());
    let Some((code, message)) = first_refused else {
        panic!("no transaction was refused past the views its graph keeps: {answers:?}");
    };
    assert_eq!(code, "Neo.TransientError.Transaction.MaximumTransactionLimitReached", "{message}");
}

/// The process's statements metered, with a pool of a byte and a floor of
/// 1 MiB: every statement's share is 1 MiB and the pool is full while a
/// statement holds anything. Put back however the test ends.
struct Pool(u64, u64, u64);

impl Pool {
    fn full() -> Pool {
        let was = Pool(
            engram_graph::interp::MEMORY_MAX_MB.swap(1000, Relaxed),
            STATEMENT_POOL.load(Relaxed),
            STATEMENT_SHARE_FLOOR.load(Relaxed),
        );
        STATEMENT_SHARE_FLOOR.store(1024 * 1024, Relaxed);
        STATEMENT_POOL.store(1, Relaxed);
        was
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        engram_graph::interp::MEMORY_MAX_MB.store(self.0, Relaxed);
        STATEMENT_POOL.store(self.1, Relaxed);
        STATEMENT_SHARE_FLOOR.store(self.2, Relaxed);
    }
}

#[test]
fn a_statement_past_its_share_of_a_full_pool_is_memory_pool_out_of_memory() {
    let _serial = serial();
    let server = serve();
    let mut sock = session(&server);
    let answered = {
        let _pool = Pool::full();
        run(&mut sock, "UNWIND range(1, 300000) AS i RETURN size(collect(i)) AS n", &[])
    };
    match answered {
        Ok(rows) => panic!("a statement past its share of a full pool was answered: {rows:?}"),
        Err((code, message)) => {
            assert_eq!(code, "Neo.TransientError.General.MemoryPoolOutOfMemoryError", "{message}")
        }
    }
    // The control: with the pool put back the same statement is answered.
    assert_eq!(
        ok(&mut sock, "UNWIND range(1, 300000) AS i RETURN size(collect(i)) AS n", &[]),
        vec![vec![Value::Int(300000)]]
    );
}

/// An embedding provider that cannot answer.
struct Down;

impl Embedder for Down {
    fn embed(&self, _texts: &[String], _space: Option<&str>) -> Result<Embedded, EmbedError> {
        Err(EmbedError::Unavailable("the provider is down".into()))
    }
}

#[test]
fn an_embedding_provider_that_cannot_answer_is_provider_unavailable() {
    let _serial = serial();
    let base = unauthenticated();
    let server = serve_with(ServerConfig {
        configure_graph: Some(Arc::new(|g: &Graph| g.set_embedder("p", Some(Arc::new(Down))))),
        ..base
    });
    let mut sock = session(&server);
    refused_with(
        &mut sock,
        "Eval(Unavailable): a provider that cannot answer",
        "RETURN ai.text.embed('t', 'p') AS v",
        &[],
        "Neo.TransientError.General.ProviderUnavailable",
    );
}

// ─── A denial, on an authenticated server ──────────────────────────────────

static SEQ: AtomicU64 = AtomicU64::new(0);

/// The server's files, removed when dropped.
struct Dirs(PathBuf);

impl Dirs {
    fn new() -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-codes-{}-{}",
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

/// A writer of the realm, and a reader of it denied the property `p`.
fn authenticated(d: &Dirs) -> ServerConfig {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.p("secrets/pw.phc"), format!("{phc}\n")).expect("write");
    let verifier = format!("'file:{}'", d.p("secrets/pw.phc").display());
    let mut text = format!(
        "{}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [[auth.role]]\nname = \"writer\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"write\"\nresource = \"realm:1\"\n\
         [[auth.role]]\nname = \"reader\"\nrealm = 1\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"reader\"\neffect = \"deny\"\naction = \"read\"\nresource = \"property:1/1/p\"\n",
        pki().tls_section(),
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        lit(&d.p("export/audit.jsonl")),
    );
    for (who, role) in [("w", "writer"), ("r", "reader")] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {verifier}\nrealms = [1]\nroles = [\"{role}\"]\n"
        ));
    }
    ServerConfig {
        security: Some(Arc::new(SecurityConfig::parse(&text).expect("the test configuration parses"))),
        workers: 2,
        ..ServerConfig::default()
    }
}

fn basic(who: &str) -> [(&'static str, Value); 3] {
    [("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))]
}

#[test]
fn a_filter_on_a_denied_property_is_forbidden() {
    let _serial = serial();
    let d = Dirs::new();
    let server = serve_with(authenticated(&d));
    let mut w = session_as(&server, &basic("w"));
    ok(&mut w, "CREATE (:L {k: 1, p: 1})", &[]);
    let mut r = session_as(&server, &basic("r"));
    refused_with(
        &mut r,
        "Forbidden: a filter on a denied property",
        "MATCH (n:L) WHERE n.p = 1 RETURN n.k",
        &[],
        "Neo.ClientError.Security.Forbidden",
    );
    // The control: the same reader reads what it is not denied.
    assert_eq!(ok(&mut r, "MATCH (n:L) RETURN n.k AS k", &[]), vec![vec![Value::Int(1)]]);
}
