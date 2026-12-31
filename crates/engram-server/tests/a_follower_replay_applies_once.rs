#![allow(clippy::disallowed_methods)]
//! A follower replay applies once (ledger L-2349). A follower replays another engine's committed writes from a log
//! that delivers each at least once; it begins each replay with `engram.follower = {stream, seq}`, and engram records
//! the seq applied in the replay's own commit. A second delivery of the seq is refused at its BEGIN as already
//! applied and runs nothing; two copies of one seq in flight commit once, the later aborting at validation and its
//! retry refused as applied; the follower's advance moves its mark up and never down, and a seq under the mark is
//! applied whatever rows it left. Only the follower role of the graph's realm names a replay or touches the record,
//! and each principal sees its own streams alone. The server is reached over the harness's TLS, as a deployment's is.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

static SEQ: AtomicU64 = AtomicU64::new(0);

const ALREADY_APPLIED: &str = "Engram.ClientError.Follower.AlreadyApplied";
const FORBIDDEN: &str = "Neo.ClientError.Security.Forbidden";
const OUTDATED: &str = "Neo.TransientError.Transaction.Outdated";
const INVALID: &str = "Neo.ClientError.Request.Invalid";

/// A directory of verifier files, removed on drop.
struct Secrets(PathBuf);

impl Secrets {
    fn new() -> Secrets {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-follower-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Secrets(d)
    }

    /// A verifier file for `password`, at test cost.
    fn verifier(&self, name: &str, password: &str) -> String {
        let phc = engram_authz::hash_password(password, &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
            .expect("hash");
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

/// Fern and Flynn are followers of realm 1 (two principals, so two records); Wendy writes realm 1 and is no
/// follower; Tad administers realm 1, on a password alone, and writes nothing. And the harness's `[tls]`.
fn config(secrets: &Secrets) -> SecurityConfig {
    let mut text = String::from(
        "[auth]\nadmin_step_up = false\n\
         [[auth.role]]\nname = \"writer\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"write\"\nresource = \"realm:1\"\n\
         [[auth.grant]]\nrole = \"writer\"\naction = \"schema_write\"\nresource = \"realm:1\"\n",
    );
    for (who, roles) in [
        ("fern", "[\"writer\", \"follower:1\"]"),
        ("flynn", "[\"writer\", \"follower:1\"]"),
        ("wendy", "[\"writer\"]"),
        ("tad", "[\"tenant_admin:1\"]"),
    ] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = \"{}\"\nrealms = [1]\nroles = {roles}\n",
            secrets.verifier(who, "pw")
        ));
    }
    text.push_str(&pki().tls_section());
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

fn serve(security: SecurityConfig) -> SocketAddr {
    serve_store(security, Store::new())
}

fn serve_store(security: SecurityConfig, store: Store) -> SocketAddr {
    engram_bolt::server::serve_databases_for_test(true);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(security)),
        read_timeout: Some(Duration::from_secs(10)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (store, Realm(1), Namespace(1)), cfg);
    });
    addr
}

/// A store sealed at rest under realm 1's key, as a deployment's is: its server requires a key view of every thread's
/// work once its boot completed, and the replay record's keys are digests under the namespace's name key.
fn sealed_store() -> Store {
    let rng = Arc::new(engram_crypto::SystemKeyRng::new());
    let ring = Arc::new(engram_crypto::KeyRing::new(
        Arc::new(engram_crypto::LocalCustodian::new(vec![(1, [4; 32])], rng.clone())),
        Arc::new(engram_crypto::MemoryKeyTable::new()) as Arc<dyn engram_crypto::KeyTable>,
        rng,
        engram_crypto::KeyRingConfig::default(),
    ));
    Store::with_at_rest(engram_store::AtRest::new(ring, Arc::new(|| 1)))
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

/// The next message: its tag and its fields.
fn read_msg(sock: &mut Stream) -> (u8, Vec<Pack>) {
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
            return (tag, fields);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

thread_local! {
    /// The message of the last failure this thread's test was sent.
    static REFUSED: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// What `asked` answered, or a panic with the refusal's code and message.
fn granted<T>(what: &str, asked: Result<T, String>) -> T {
    asked.unwrap_or_else(|code| panic!("{what}: {code}: {}", REFUSED.with(|r| r.borrow().clone())))
}

/// The failure's code, if `fields` are a FAILURE's.
fn code_of(tag: u8, fields: Vec<Pack>) -> Option<String> {
    if tag != 0x7F {
        return None;
    }
    match fields.into_iter().next().map(|f| f.into_value()) {
        Some(Ok(Value::Map(m))) => match m.get("code") {
            Some(Value::Str(c)) => {
                // Beside the panic of a test that fails for it: the code alone does not say why.
                eprintln!("refused: {c}: {:?}", m.get("message"));
                REFUSED.with(|r| *r.borrow_mut() = format!("{:?}", m.get("message")));
                Some(c.clone())
            }
            other => panic!("a failure with no code: {other:?}"),
        },
        _ => panic!("a failure with no metadata"),
    }
}

/// A session of `who`, logged on.
fn session(addr: SocketAddr, who: &str) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_msg(&mut sock).0, 0x70, "HELLO");
    sock.write_all(&msg(0x6A, vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])]))
        .expect("logon");
    assert_eq!(read_msg(&mut sock).0, 0x70, "{who} logs on");
    sock
}

/// RESET after a failure, so the session goes on.
fn reset(sock: &mut Stream) {
    sock.write_all(&msg(0x0F, vec![])).expect("reset");
    loop {
        if read_msg(sock).0 == 0x70 {
            return;
        }
    }
}

/// RUN + PULL `q`: its rows, or its failure's code (the session reset).
fn run(sock: &mut Stream, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, fields) = read_msg(sock);
    if let Some(code) = code_of(tag, fields) {
        let _ = read_msg(sock); // the PULL's IGNORED
        reset(sock);
        return Err(code);
    }
    let mut rows = Vec::new();
    loop {
        let (tag, fields) = read_msg(sock);
        match tag {
            0x71 => match fields.into_iter().next().map(|f| f.into_value()) {
                Some(Ok(Value::List(row))) => rows.push(row.to_vec()),
                other => panic!("a record that is not a list: {other:?}"),
            },
            0x70 => return Ok(rows),
            other => {
                let code = code_of(other, fields).unwrap_or_else(|| panic!("{q}: 0x{other:02X}"));
                reset(sock);
                return Err(code);
            }
        }
    }
}

/// BEGIN a replay of `seq` on `stream`: `Ok` when it opened, else its failure's code (the session reset).
fn begin(sock: &mut Stream, stream: &str, seq: i64) -> Result<(), String> {
    begin_on(sock, "neo4j", stream, seq)
}

/// [`begin`] on the database `db` of the session's namespace.
fn begin_on(sock: &mut Stream, db: &str, stream: &str, seq: i64) -> Result<(), String> {
    let named: BTreeMap<String, Value> = [("stream".to_string(), s(stream)), ("seq".to_string(), Value::Int(seq))]
        .into_iter()
        .collect();
    let meta = BTreeMap::from([("engram.follower".to_string(), Value::Map(named))]);
    sock.write_all(&msg(0x11, vec![map(&[("tx_metadata", Value::Map(meta)), ("db", s(db))])])).expect("begin");
    let (tag, fields) = read_msg(sock);
    match code_of(tag, fields) {
        None => Ok(()),
        Some(code) => {
            reset(sock);
            Err(code)
        }
    }
}

/// COMMIT: `Ok`, or its failure's code (the session reset).
fn commit(sock: &mut Stream) -> Result<(), String> {
    sock.write_all(&msg(0x12, vec![map(&[])])).expect("commit");
    let (tag, fields) = read_msg(sock);
    match code_of(tag, fields) {
        None => Ok(()),
        Some(code) => {
            reset(sock);
            Err(code)
        }
    }
}

fn count(sock: &mut Stream, q: &str) -> i64 {
    match run(sock, q).expect("the count").first().and_then(|r| r.first()) {
        Some(Value::Int(n)) => *n,
        other => panic!("{q}: {other:?}"),
    }
}

/// A replay of schema statements applies once too (ledger L-2370): the platform's follower replays its schema setup
/// as the managed transaction the primary ran it in. Its COMMIT applies them in a fresh transaction, which reads the
/// seq's row again, so of two copies of one seq the later is told it is applied, and the constraint stands once.
#[test]
fn two_copies_of_a_replay_of_schema_statements_apply_once() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets));
    let mut fern = session(addr, "fern");
    let mut second = session(addr, "fern");
    let ddl = "CREATE CONSTRAINT kg_req IF NOT EXISTS FOR (r:AcornCanopy) REQUIRE r.id IS UNIQUE";
    begin(&mut fern, "s", 3).expect("the first copy opens");
    begin(&mut second, "s", 3).expect("the second copy opens: neither has committed");
    run(&mut fern, ddl).expect("the first copy's schema statement");
    run(&mut second, ddl).expect("the second copy's schema statement");
    commit(&mut fern).expect("the first copy commits");
    assert_eq!(commit(&mut second), Err(ALREADY_APPLIED.to_string()), "the second finds seq 3 applied at its commit");
    assert_eq!(begin(&mut second, "s", 3), Err(ALREADY_APPLIED.to_string()), "and a retry is told so at its BEGIN");
    let named = run(&mut fern, "SHOW CONSTRAINTS YIELD name").expect("the constraints");
    let kg = named.iter().filter(|r| r.first() == Some(&s("kg_req"))).count();
    assert_eq!(kg, 1, "the constraint stands once: {named:?}");
    // The constraint is built and enforced.
    run(&mut fern, "CREATE (:AcornCanopy {id: 1})").expect("a first request");
    assert!(run(&mut fern, "CREATE (:AcornCanopy {id: 1})").is_err(), "a duplicate is refused");

    // The plain form too: the second copy is told its seq is applied, as a duplicate is, and not that the constraint
    // exists — its COMMIT looks at the seq before it builds anything.
    let plain = "CREATE CONSTRAINT kg_plain FOR (r:KgPlain) REQUIRE r.id IS UNIQUE";
    begin(&mut fern, "s", 4).expect("the first copy opens");
    begin(&mut second, "s", 4).expect("the second copy opens");
    run(&mut fern, plain).expect("queued");
    run(&mut second, plain).expect("queued: nothing of the first is committed yet");
    commit(&mut fern).expect("the first copy commits");
    assert_eq!(commit(&mut second), Err(ALREADY_APPLIED.to_string()), "a duplicate, not an existing constraint");
}

/// A replay in a second database of the namespace applies once there, and its record is that database's: the same
/// seq of the same stream is unknown at home, and nothing it wrote is there.
#[test]
fn a_replay_in_a_second_database_is_recorded_there_alone() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets));
    // Tad may read no graph, so that session is bound to none: the statement says which namespace.
    granted("a database", run(&mut session(addr, "tad"), "CREATE DATABASE harbor ON GRAPH 1/1"));
    let mut fern = session(addr, "fern");
    granted("a replay opens in harbor", begin_on(&mut fern, "harbor", "h", 1));
    granted("its write", run(&mut fern, "CREATE (:Replayed {seq: 1})"));
    granted("it commits", commit(&mut fern));
    assert_eq!(begin_on(&mut fern, "harbor", "h", 1), Err(ALREADY_APPLIED.to_string()), "a second delivery ran");
    granted("a database's record of a replay is taken for its home's", begin(&mut fern, "h", 1));
    assert_eq!(count(&mut fern, "MATCH (n:Replayed) RETURN count(n)"), 0, "a replay in a database wrote at home");
    granted("the home's own seq 1", commit(&mut fern));
    granted("the next opens", begin_on(&mut fern, "harbor", "h", 2));
    assert_eq!(count(&mut fern, "MATCH (n:Replayed) RETURN count(n)"), 1);
    granted("the next commits", commit(&mut fern));
    // Closed to writes, it takes no record of a replay either, one that wrote nothing included.
    granted("closed to writes", run(&mut session(addr, "tad"), "ALTER DATABASE harbor SET ACCESS READ ONLY ON GRAPH 1/1"));
    granted("it opens", begin_on(&mut fern, "harbor", "h", 3));
    assert_eq!(
        commit(&mut fern),
        Err("Neo.ClientError.General.WriteOnReadOnlyAccessDatabase".to_string()),
        "a replay's record was written to a database closed to writes"
    );
    granted("opened to writes", run(&mut session(addr, "tad"), "ALTER DATABASE harbor SET ACCESS READ WRITE ON GRAPH 1/1"));
    assert_eq!(begin_on(&mut fern, "harbor", "h", 3), Ok(()), "its seq was not recorded");
}

/// A write and a schema statement never share a transaction, as Neo4j types one, and the refusal carries Neo4j's
/// code (ledger L-2370).
#[test]
fn a_replay_holding_a_write_and_a_schema_statement_is_refused_with_neo4js_code() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets));
    let mut fern = session(addr, "fern");
    begin(&mut fern, "u", 1).expect("opens");
    run(&mut fern, "CREATE (:Replayed {seq: 1})").expect("its write");
    assert_eq!(
        run(&mut fern, "CREATE INDEX i_after IF NOT EXISTS FOR (n:Replayed) ON (n.seq)"),
        Err("Neo.ClientError.Transaction.ForbiddenDueToTransactionType".to_string()),
        "a schema statement after a write"
    );
    begin(&mut fern, "u", 2).expect("opens");
    run(&mut fern, "CREATE INDEX i_first IF NOT EXISTS FOR (n:Replayed) ON (n.seq)").expect("its schema statement");
    assert_eq!(
        run(&mut fern, "MATCH (n:Nothing) SET n.x = 1"),
        Err("Neo.ClientError.Transaction.ForbiddenDueToTransactionType".to_string()),
        "a write after a schema statement, though it matches nothing"
    );
    assert_eq!(count(&mut fern, "MATCH (n:Replayed) RETURN count(n)"), 0, "nothing of either stands");
}

/// A replayed `CALL { … } IN TRANSACTIONS` (ledger L-2378) runs as one CALL of the replay. Its primary ran it as an
/// autocommit statement, committing batch by batch; a replay is an explicit transaction, which refused it, and the
/// platform's follower passed every such write as the statement's fault (1,454 of one statement on a loaded server's first
/// drain of the durable log, 2026-11-30). Now the replay's one commit takes every batch with its seq: a second
/// delivery runs nothing, and a replay undone leaves none of them. A transaction that is no replay still refuses it.
#[test]
fn a_replayed_call_in_transactions_applies_its_batches_once_in_one_commit() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets));
    let mut fern = session(addr, "fern");
    let batched = |label: &str| {
        format!("UNWIND range(1, 25) AS i CALL {{ WITH i CREATE (:{label} {{i: i}}) }} IN TRANSACTIONS OF 10 ROWS")
    };

    begin(&mut fern, "b", 1).expect("a replay opens");
    run(&mut fern, &batched("Batched")).expect("a replay runs it");
    assert_eq!(count(&mut fern, "MATCH (n:Batched) RETURN count(n)"), 25, "the replay reads every batch it wrote");
    commit(&mut fern).expect("it commits with its seq");
    assert_eq!(count(&mut fern, "MATCH (n:Batched) RETURN count(n)"), 25);
    assert_eq!(begin(&mut fern, "b", 1), Err(ALREADY_APPLIED.to_string()), "a second delivery is refused");
    assert_eq!(count(&mut fern, "MATCH (n:Batched) RETURN count(n)"), 25, "and nothing ran twice");

    // Undone, it leaves no batch: the replay is one transaction, its seq not recorded.
    begin(&mut fern, "b", 2).expect("a replay opens");
    run(&mut fern, &batched("Undone")).expect("a replay runs it");
    reset(&mut fern);
    assert_eq!(count(&mut fern, "MATCH (n:Undone) RETURN count(n)"), 0, "no batch of a replay undone stands");
    assert_eq!(begin(&mut fern, "b", 2), Ok(()), "and its seq was not recorded");
    reset(&mut fern);

    // An explicit transaction that is no replay refuses it, as Neo4j does.
    fern.write_all(&msg(0x11, vec![map(&[])])).expect("begin");
    assert_eq!(read_msg(&mut fern).0, 0x70, "a plain BEGIN");
    assert!(run(&mut fern, &batched("Plain")).is_err(), "refused outside a replay");
    assert_eq!(count(&mut fern, "MATCH (n:Plain) RETURN count(n)"), 0);
}

#[test]
fn a_follower_replay_applies_once_and_its_record_is_the_follower_roles_alone() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets));
    let mut fern = session(addr, "fern");

    // Applied once: the seq recorded in the replay's commit, a second delivery refused at its BEGIN, nothing run.
    begin(&mut fern, "t", 5).expect("a replay opens");
    run(&mut fern, "CREATE (:Replayed {seq: 5})").expect("its write");
    commit(&mut fern).expect("it commits");
    assert_eq!(begin(&mut fern, "t", 5), Err(ALREADY_APPLIED.to_string()), "a second delivery of seq 5");
    assert_eq!(count(&mut fern, "MATCH (n:Replayed) RETURN count(n)"), 1, "the write ran once");

    // Where the stream stands, its own principal's alone.
    let streams = "CALL engram.follower.streams() YIELD stream, below, first, pending RETURN stream, below, first, pending";
    assert_eq!(
        run(&mut fern, streams).expect("its streams"),
        vec![vec![s("t"), Value::Int(0), Value::Int(5), Value::Int(1)]],
        "seq 5 applied, no mark yet"
    );
    let mut flynn = session(addr, "flynn");
    assert_eq!(run(&mut flynn, streams).expect("flynn's streams"), Vec::<Vec<Value>>::new(), "another follower's");
    assert_eq!(begin(&mut flynn, "t", 5), Ok(()), "another principal's stream t is its own");
    run(&mut flynn, "RETURN 1").expect("a statement");
    commit(&mut flynn).expect("flynn's seq 5 commits");

    // Two copies of one seq in flight (a consumer handed over during a roll): both open, both write, the later
    // commit aborts at validation, and its retry is refused as applied.
    let mut second = session(addr, "fern");
    begin(&mut fern, "t", 9).expect("the first copy opens");
    begin(&mut second, "t", 9).expect("the second copy opens: neither has committed");
    run(&mut fern, "CREATE (:Replayed {seq: 9})").expect("the first copy's write");
    run(&mut second, "CREATE (:Replayed {seq: 9})").expect("the second copy's write");
    commit(&mut fern).expect("the first copy commits");
    assert_eq!(commit(&mut second), Err(OUTDATED.to_string()), "the second aborts at validation");
    assert_eq!(begin(&mut second, "t", 9), Err(ALREADY_APPLIED.to_string()), "its retry is told seq 9 is applied");
    assert_eq!(count(&mut fern, "MATCH (n:Replayed {seq: 9}) RETURN count(n)"), 1, "seq 9 ran once");

    // The advance: monotonic, its rows cleared, the seqs it passed with no row counted.
    let advance = |sock: &mut Stream, through: i64| {
        run(
            sock,
            &format!(
                "CALL engram.follower.advance('t', {through}) YIELD below, moved, cleared, unapplied \
                 RETURN below, moved, cleared, unapplied"
            ),
        )
        .expect("the advance")
    };
    assert_eq!(
        advance(&mut fern, 9),
        vec![vec![Value::Int(10), Value::Bool(true), Value::Int(2), Value::Int(3)]],
        "seqs 5 and 9 cleared; 6, 7 and 8 passed with no row"
    );
    assert_eq!(
        advance(&mut fern, 4),
        vec![vec![Value::Int(10), Value::Bool(false), Value::Int(0), Value::Int(0)]],
        "an advance under the mark changes nothing"
    );
    assert_eq!(begin(&mut fern, "t", 7), Err(ALREADY_APPLIED.to_string()), "under the mark is applied, row or not");
    assert_eq!(
        run(&mut fern, streams).expect("its streams"),
        vec![vec![s("t"), Value::Int(10), Value::Int(5), Value::Int(0)]]
    );

    // Only the follower role names a replay or touches the record.
    let mut wendy = session(addr, "wendy");
    assert_eq!(begin(&mut wendy, "t", 1), Err(FORBIDDEN.to_string()), "a writer without the follower role");
    assert_eq!(run(&mut wendy, streams), Err(FORBIDDEN.to_string()), "nor reads a follower's record");
    assert_eq!(
        run(&mut wendy, "CALL engram.follower.advance('t', 100) YIELD below RETURN below"),
        Err(FORBIDDEN.to_string()),
        "nor moves one"
    );
    // The record is no data: the graph shows only what the replays wrote.
    assert_eq!(count(&mut wendy, "MATCH (n) RETURN count(n)"), 2, "seq 5 and seq 9's nodes, nothing of the record");
}

/// A replay's statements came from the follower's log, which every writer of it fills: none of them may act on the
/// follower's own record. Run under the follower's role, an `advance` would have moved the mark past every seq to come,
/// and every later replay would have been refused as already applied, every write dropped and nothing said (the security
/// session's review of the platform follower, 2026-11-24). Refused as the statement's fault, which a follower passes.
#[test]
fn a_replayed_statement_never_acts_on_its_followers_record() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets));
    let mut fern = session(addr, "fern");
    let streams = "CALL engram.follower.streams() YIELD stream, below, first, pending RETURN stream, below, first, pending";

    begin(&mut fern, "t", 1).expect("a replay opens");
    assert_eq!(
        run(&mut fern, "CALL engram.follower.advance('t', 9223372036854775000) YIELD below RETURN below"),
        Err(INVALID.to_string()),
        "an advance inside a replay"
    );
    begin(&mut fern, "t", 2).expect("the next replay opens: the mark did not move");
    assert_eq!(run(&mut fern, streams), Err(INVALID.to_string()), "nor reads the record inside a replay");
    begin(&mut fern, "t", 3).expect("and the next");
    run(&mut fern, "CREATE (:Replayed {seq: 3})").expect("its write");
    commit(&mut fern).expect("it commits");
    // Nor through a statement text a call runs (engram.snapshot.run authorizes its statement as one of the session's
    // own): refused before the bookmark is read, so any string will do for it.
    begin(&mut fern, "t", 5).expect("a replay opens");
    assert_eq!(
        run(
            &mut fern,
            "CALL engram.snapshot.run('no-bookmark', 'CALL engram.follower.streams() YIELD stream RETURN stream') \
             YIELD value RETURN value"
        ),
        Err(INVALID.to_string()),
        "nor through a statement text a call runs"
    );
    assert_eq!(
        run(&mut fern, streams).expect("outside a replay, the record reads"),
        vec![vec![s("t"), Value::Int(0), Value::Int(3), Value::Int(1)]],
        "only seq 3 applied; no mark moved"
    );
    assert_eq!(begin(&mut fern, "t", 4), Ok(()), "seq 4 is not under any mark");
}

/// The first replay after a boot, over a store sealed at rest, before any other work opened the namespace's name key.
/// Its BEGIN computed the stream's digest under that key with no key view installed, and a store that requires key
/// views refused to open it: every first replay after a restart failed (found by the platform follower's integration
/// test, 2026-11-24, on build 1065) until some keyed work happened to open the key first.
#[test]
fn the_first_replay_after_a_boot_over_a_store_sealed_at_rest_is_applied() {
    let secrets = Secrets::new();
    let store = sealed_store();
    let addr = serve_store(config(&secrets), store.clone());
    let mut fern = session(addr, "fern");
    assert!(store.key_views_required(), "the boot requires key views, as a deployment's does");

    assert_eq!(begin(&mut fern, "t", 0), Ok(()), "the first replay after the boot opens");
    run(&mut fern, "CREATE (:Replayed {seq: 0})").expect("its write");
    commit(&mut fern).expect("it commits");
    assert_eq!(begin(&mut fern, "t", 0), Err(ALREADY_APPLIED.to_string()), "and was recorded");
    assert_eq!(count(&mut fern, "MATCH (n:Replayed) RETURN count(n)"), 1, "the write ran once");
}

/// The platform's boot statement replayed over a catalogue restored as a loaded server's (ledger L-2376): the same rule held
/// under another name, a constraint and its own index row of one name. Its IF NOT EXISTS is nothing at its RUN, and the
/// replay commits its seq alone, as Neo4j commits the statement; the durable follower stopped behind it at offset 1510
/// on 2026-11-30, refused at the COMMIT. The plain form is refused at its RUN with Neo4j's code, and records no seq.
#[test]
fn a_replayed_if_not_exists_over_an_equivalent_rule_under_another_name_commits_as_nothing() {
    let secrets = Secrets::new();
    let addr = serve(config(&secrets));
    let mut fern = session(addr, "fern");
    run(&mut fern, "CREATE INDEX pollen_agent_id FOR (a:Pollen) ON (a.cedar_burl)").expect("its index row");
    run(&mut fern, "CREATE CONSTRAINT pollen_agent_id FOR (a:Pollen) REQUIRE a.cedar_burl IS UNIQUE")
        .expect("its rule, over that row");
    let boot = "CREATE CONSTRAINT pollen_id IF NOT EXISTS FOR (a:Pollen) REQUIRE a.cedar_burl IS UNIQUE";

    begin(&mut fern, "boot", 1).expect("a replay opens");
    run(&mut fern, boot).expect("nothing, at its RUN");
    commit(&mut fern).expect("its COMMIT: the seq alone");
    assert_eq!(begin(&mut fern, "boot", 1), Err(ALREADY_APPLIED.to_string()), "the seq was recorded");
    let named = "SHOW CONSTRAINTS YIELD name WHERE name = 'pollen_id' RETURN count(*)";
    assert_eq!(count(&mut fern, named), 0, "nothing was made");

    begin(&mut fern, "boot", 2).expect("a replay opens");
    let plain = "CREATE CONSTRAINT pollen_id FOR (a:Pollen) REQUIRE a.cedar_burl IS UNIQUE";
    assert_eq!(run(&mut fern, plain), Err("Neo.ClientError.Schema.ConstraintAlreadyExists".to_string()));
    assert_eq!(begin(&mut fern, "boot", 2), Ok(()), "its seq was not recorded");
    reset(&mut fern);
}

/// RUN + PULL `q`, which fails: its failure's code and message (the session reset).
fn failure(sock: &mut Stream, q: &str) -> (String, String) {
    let mut b = msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, fields) = read_msg(sock);
    assert_eq!(tag, 0x7F, "{q} was answered");
    let _ = read_msg(sock); // the PULL's IGNORED
    reset(sock);
    let Some(Ok(Value::Map(m))) = fields.into_iter().next().map(|f| f.into_value()) else {
        panic!("a failure with no metadata");
    };
    let text = |k: &str| match m.get(k) {
        Some(Value::Str(v)) => v.clone(),
        other => panic!("a failure's {k}: {other:?}"),
    };
    (text("code"), text("message"))
}

/// A REPLAY THAT MEETS A NODE THE STORE HAS LOST is told that it stands still on it, by its id (ledger L-2704). Its
/// code is the one its follower runs again, and no run gets past it: with the words of a lost race, a follower that
/// stood still for good looked like one that lost races. It takes ten seconds of the server's clock for a node gone to
/// be a node lost; until then it may be a race, and is answered as one.
#[test]
fn a_replay_that_meets_a_lost_node_is_told_it_stands_still_on_it() {
    let secrets = Secrets::new();
    let store = Store::new();
    let addr = serve_store(config(&secrets), store.clone());
    let mut fern = session(addr, "fern");
    run(&mut fern, "CREATE (:R {id: 'r'})-[:HAS]->(:H {id: 1})").expect("the fixture");
    let id = count(&mut fern, "MATCH (h:H) RETURN id(h)") as u64;
    let nodes = KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: Kind::NODE, partition: Partition(0) };
    // Its record and nothing else: the relationship's row names it still.
    engram_store::with_key_view(engram_store::MaintenanceView::graph(Realm(1), Namespace(1)), || {
        store.delete(&nodes, &id.to_be_bytes());
    });
    let write = "MATCH p = (r:R)-[:HAS*1..2]->() SET r.n = size([x IN nodes(p) | x.id])";
    let told = format!("stands still on a lost node {id}");
    let mut last = None;
    // Thirty seconds of tries, a tenth apart.
    for _ in 0..300 {
        begin(&mut fern, "s", 7).expect("the replay opens");
        let (code, message) = failure(&mut fern, write);
        assert_eq!(code, OUTDATED, "a code its follower does not run again: {message}");
        let said = message.contains(&told);
        last = Some(message);
        if said {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let last = last.expect("a try");
    assert!(last.contains(&told) && last.contains("seq 7"), "a replay on a lost node was not told it stands still: {last}");
}
