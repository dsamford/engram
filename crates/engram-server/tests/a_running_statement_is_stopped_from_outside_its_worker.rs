// Real sockets, threads and a real clock: how long a statement runs on, and
// whether a worker comes back, is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! Stopping a running statement over a real socket (remediation plan H11,
//! part 3).
//!
//! A statement runs on its engine worker, and every session pinned to that
//! worker waits behind it. Before this a statement ran until it ended: no
//! timeout, a RESET read only once it had finished, a client that went away
//! leaving it running for nobody, and a driver's `tx_timeout` accepted and
//! not acted on. Each is now a flag the engine reads at its checkpoints, set
//! from outside the worker — the server's watchdog for a timeout and a
//! session that ended, the connection's reader for RESET and disconnect —
//! and each case here is shown over the wire on a server with ONE worker, so
//! a statement that is not stopped is a worker that never comes back.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::host::{Connection, Host, HostOptions};
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

/// A statement that streams for longer than any test waits: 2.7 × 10¹⁰ rows
/// of a product of three lists, none of which satisfies its filter, so it
/// holds its worker and answers nothing until it is stopped.
const SLOW: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                    WITH a, b, c WHERE a + b + c < 0 RETURN count(*) AS n";

/// How long a stopped statement may take to answer its failure, from the
/// moment it should have been stopped: the watchdog's tick, the engine's next
/// checkpoint, and a debug build's unwinding, with room for a loaded machine.
const ANSWERS_WITHIN: Duration = Duration::from_secs(3);

/// A server on loopback with one engine worker, no authentication, and a
/// bound of `statement_timeout_secs` on a statement, `0` for none. It serves
/// TLS, as a deployment does: authentication off and the harness's `[tls]`,
/// in a configuration file whose `[limits] statement_timeout_seconds` is
/// then the bound — in whole seconds, and read in place of
/// `ServerConfig::statement_timeout`.
fn serve(statement_timeout_secs: u64) -> SocketAddr {
    let sec = SecurityConfig::parse(&format!(
        "{}\n[limits]\nstatement_timeout_seconds = {statement_timeout_secs}\n",
        pki().unauthenticated_config()
    ))
    .expect("the test configuration parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        workers: 1,
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(30)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

// ─── Wire ───────────────────────────────────────────────────────────────────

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

/// The next message, or `None` when nothing came before the socket's read
/// timeout — a worker that never came back.
fn read_one(sock: &mut Stream) -> Option<(u8, Vec<Value>)> {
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
            return Some((tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect()));
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).ok()?;
        payload.extend_from_slice(&chunk);
    }
}

fn expect(sock: &mut Stream, tag: u8, what: &str) -> Vec<Value> {
    match read_one(sock) {
        Some((t, f)) if t == tag => f,
        Some((t, f)) => panic!("{what}: expected 0x{tag:02X}, got 0x{t:02X} {f:?}"),
        None => panic!("{what}: no answer — the statement was not stopped, and its worker never came back"),
    }
}

fn code_of(fields: &[Value]) -> String {
    match fields.first() {
        Some(Value::Map(m)) => match m.get("code") {
            Some(Value::Str(c)) => c.clone(),
            other => panic!("no failure code: {other:?}"),
        },
        other => panic!("not a failure: {other:?}"),
    }
}

/// A connection at Ready, its reads bounded by `patience`.
fn open(addr: SocketAddr, patience: Duration) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(patience)).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(HELLO, vec![map(&[("user_agent", s("stop-test/1"))])])).expect("hello");
    expect(&mut sock, SUCCESS, "HELLO");
    sock.write_all(&msg(LOGON, vec![map(&[("scheme", s("none"))])])).expect("logon");
    expect(&mut sock, SUCCESS, "LOGON");
    sock
}

/// RUN `query` with `extra`, and PULL everything.
fn send_run(sock: &mut Stream, query: &str, extra: &[(&str, Value)]) {
    let mut bytes = msg(RUN, vec![Pack::Value(s(query)), map(&[]), map(extra)]);
    bytes.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&bytes).expect("run");
}

/// The rows of a statement that answers.
fn answered(sock: &mut Stream, query: &str) -> Vec<Vec<Value>> {
    send_run(sock, query, &[]);
    expect(sock, SUCCESS, query);
    let mut rows = Vec::new();
    loop {
        match read_one(sock) {
            Some((RECORD, f)) => rows.push(match f.into_iter().next() {
                Some(Value::List(l)) => l.to_vec(),
                other => panic!("a record of {other:?}"),
            }),
            Some((SUCCESS, _)) => return rows,
            other => panic!("{query}: {other:?}"),
        }
    }
}

/// The failure a stopped RUN answers, its PULL ignored; and how long it took.
fn stopped(sock: &mut Stream, since: Instant) -> (String, Duration) {
    let f = expect(sock, FAILURE, "the stopped RUN");
    let took = since.elapsed();
    expect(sock, IGNORED, "its PULL");
    (code_of(&f), took)
}

fn reset(sock: &mut Stream) {
    sock.write_all(&msg(RESET, vec![])).expect("reset");
    expect(sock, SUCCESS, "RESET");
}

// ─── The statement timeout ──────────────────────────────────────────────────

#[test]
fn a_statement_past_its_timeout_is_cancelled_and_frees_its_worker() {
    let timeout = Duration::from_secs(1);
    let addr = serve(timeout.as_secs());
    let patience = timeout + ANSWERS_WITHIN;
    // Opened first: with one worker, a session opened behind a running
    // statement would wait for it to say HELLO.
    let mut other = open(addr, patience + ANSWERS_WITHIN);
    let mut slow = open(addr, patience);

    let started = Instant::now();
    send_run(&mut slow, SLOW, &[]);
    std::thread::sleep(Duration::from_millis(100));
    // Behind it on the one worker.
    let queued = Instant::now();
    send_run(&mut other, "RETURN 1 AS n", &[]);

    let (code, took) = stopped(&mut slow, started);
    assert_eq!(code, "Neo.ClientError.Transaction.TransactionTimedOut", "a timeout is answered as Neo4j answers one");
    assert!(took >= timeout, "it was stopped before its timeout: {took:?}");
    assert!(took < patience, "it ran {took:?} against a timeout of {timeout:?}");

    // And the worker it held is back: the statement queued behind it answers.
    expect(&mut other, SUCCESS, "the queued RUN");
    let f = expect(&mut other, RECORD, "the queued RUN's row");
    assert_eq!(f, vec![Value::List(vec![Value::Int(1)].into())]);
    expect(&mut other, SUCCESS, "the queued PULL");
    assert!(queued.elapsed() < patience, "the worker came back after {:?}", queued.elapsed());

    // The session that was stopped is usable once reset.
    reset(&mut slow);
    assert_eq!(answered(&mut slow, "RETURN 2 AS n"), vec![vec![Value::Int(2)]]);
}

// ─── RESET and disconnect ───────────────────────────────────────────────────

#[test]
fn a_reset_cancels_the_running_statement() {
    let addr = serve(0);
    let mut sock = open(addr, ANSWERS_WITHIN);
    send_run(&mut sock, SLOW, &[]);
    std::thread::sleep(Duration::from_millis(300));
    let sent = Instant::now();
    sock.write_all(&msg(RESET, vec![])).expect("reset");
    let (code, took) = stopped(&mut sock, sent);
    assert_eq!(code, "Neo.ClientError.Transaction.Terminated", "a RESET terminates; a driver does not retry it");
    expect(&mut sock, SUCCESS, "the RESET");
    assert!(took < ANSWERS_WITHIN, "it ran {took:?} past its RESET");
    // The same session goes on.
    assert_eq!(answered(&mut sock, "RETURN 1 AS n"), vec![vec![Value::Int(1)]]);
}

#[test]
fn a_disconnect_cancels_the_running_statement() {
    let addr = serve(0);
    let mut other = open(addr, ANSWERS_WITHIN * 2);
    {
        let mut gone = open(addr, ANSWERS_WITHIN);
        send_run(&mut gone, SLOW, &[]);
        std::thread::sleep(Duration::from_millis(300));
        let _ = gone.get_ref().shutdown(std::net::Shutdown::Both);
    }
    // Nobody is left to read its answer: the one worker is free only if the
    // statement stopped when its client went.
    let sent = Instant::now();
    assert_eq!(answered(&mut other, "RETURN 1 AS n"), vec![vec![Value::Int(1)]]);
    assert!(sent.elapsed() < ANSWERS_WITHIN, "the worker came back after {:?}", sent.elapsed());
}

/// A server whose readers close a connection that has sent nothing for
/// `idle` — `--read-timeout-secs`, `ServerConfig::read_timeout` — and whose
/// statements run for at most `statement_timeout_secs`, configured as
/// [`serve`]'s is.
fn serve_reaping_after(idle: Duration, statement_timeout_secs: u64) -> SocketAddr {
    let text = format!(
        "{}\n[limits]\nstatement_timeout_seconds = {statement_timeout_secs}\n",
        pki().unauthenticated_config()
    );
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        workers: 1,
        security: Some(Arc::new(sec)),
        read_timeout: Some(idle),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

/// A client waiting on a long statement sends nothing, and that is not
/// idleness (batch 3p, D5): a connection whose statement is running is not
/// closed by the server's idle read timeout. The statement runs on, bounded
/// by the statement timeout, and its client is told that timeout ended it.
/// The idle read timeout cut it instead, and the client was told the read
/// timeout had closed its connection, which had sent nothing while the
/// statement ran: A loaded server's `engram.checkpoint()`, waiting 451 s behind a
/// 660 s compaction (2026-11-03), was cut so. Before that it was told its
/// client had disconnected, which it had not.
#[test]
fn a_statement_running_past_the_idle_read_timeout_runs_on_to_its_own_timeout() {
    let idle = Duration::from_millis(300);
    let addr = serve_reaping_after(idle, 2);
    let mut sock = open(addr, Duration::from_secs(2) + ANSWERS_WITHIN);
    let sent = Instant::now();
    send_run(&mut sock, SLOW, &[]);
    let f = expect(&mut sock, FAILURE, "the RUN the statement timeout stopped");
    let took = sent.elapsed();
    let message = match f.first() {
        Some(Value::Map(m)) => match m.get("message") {
            Some(Value::Str(s)) => s.clone(),
            other => panic!("no failure message: {other:?}"),
        },
        other => panic!("not a failure: {other:?}"),
    };
    assert!(
        !message.contains("read timeout") && !message.contains("disconnected"),
        "a running statement was cut by the server's idle read timeout ({idle:?}) after {took:?}: {message}"
    );
    assert!(
        message.contains("statement timeout"),
        "the statement was not ended by its statement timeout: {message}"
    );
    assert!(took >= Duration::from_secs(2), "the statement ended after {took:?}, before its timeout of 2 s");
    // The connection is still the client's: its PULL ignored, a RESET, and
    // it is answered.
    expect(&mut sock, IGNORED, "its PULL");
    reset(&mut sock);
    assert_eq!(answered(&mut sock, "RETURN 1 AS one"), vec![vec![Value::Int(1)]]);
}

/// A CONNECTION WHOSE STATEMENT OUTLIVED THE IDLE READ TIMEOUT IS GIVEN THAT
/// TIMEOUT AGAIN ONCE THE STATEMENT ENDS (batch 3p, D5's review). The reader
/// held the idle timeout off by re-arming its read, which took the socket's
/// timeout for the one wanted: the read had set it to the smaller of the
/// idle timeout and the stop poll (500 ms), so from the first statement that
/// ran past the idle timeout the connection was reaped after half a second
/// of quiet — right after the long statement it had waited on. An idle
/// timeout of 2 s, above the poll, and a statement stopped by its own
/// timeout of 3 s: a second's quiet after it, past the poll and within the
/// idle timeout, and the connection still answers.
#[test]
fn a_connection_whose_statement_outlived_the_idle_read_timeout_has_its_idle_timeout_again_after_it() {
    let idle = Duration::from_secs(2);
    let addr = serve_reaping_after(idle, 3);
    let mut sock = open(addr, Duration::from_secs(3) + ANSWERS_WITHIN);
    send_run(&mut sock, SLOW, &[]);
    let f = expect(&mut sock, FAILURE, "the RUN the statement timeout stopped");
    let message = match f.first() {
        Some(Value::Map(m)) => match m.get("message") {
            Some(Value::Str(s)) => s.clone(),
            other => panic!("no failure message: {other:?}"),
        },
        other => panic!("not a failure: {other:?}"),
    };
    assert!(message.contains("statement timeout"), "the statement was not ended by its statement timeout: {message}");
    expect(&mut sock, IGNORED, "its PULL");
    // Quiet past the stop poll and within the idle timeout.
    std::thread::sleep(Duration::from_secs(1));
    sock.write_all(&msg(RESET, vec![])).expect("reset");
    assert!(
        matches!(read_one(&mut sock), Some((SUCCESS, _))),
        "a connection quiet for 1 s after a statement that outlived its idle timeout of {idle:?} was reaped as idle"
    );
    assert_eq!(answered(&mut sock, "RETURN 1 AS one"), vec![vec![Value::Int(1)]]);
}

/// A statement whose client went away while it waited for the worker — sent,
/// then left, behind another session's statement — is not run when its turn
/// comes: nobody is left to read its answer, and running it would hold the
/// worker for every session behind it.
#[test]
fn a_statement_its_client_left_before_it_began_is_not_run() {
    let addr = serve(0);
    let mut busy = open(addr, ANSWERS_WITHIN);
    let mut after = open(addr, ANSWERS_WITHIN * 2);
    let mut gone = open(addr, ANSWERS_WITHIN);
    // The one worker is busy...
    send_run(&mut busy, SLOW, &[]);
    std::thread::sleep(Duration::from_millis(300));
    // ...so this waits behind it, and its client goes.
    send_run(&mut gone, SLOW, &[]);
    std::thread::sleep(Duration::from_millis(100));
    let _ = gone.get_ref().shutdown(std::net::Shutdown::Both);
    drop(gone);
    std::thread::sleep(Duration::from_millis(200));
    // Queued behind the one that was left.
    send_run(&mut after, "RETURN 1 AS n", &[]);
    std::thread::sleep(Duration::from_millis(100));
    // The worker comes back from the first statement...
    let sent = Instant::now();
    busy.write_all(&msg(RESET, vec![])).expect("reset");
    let (code, _) = stopped(&mut busy, sent);
    assert_eq!(code, "Neo.ClientError.Transaction.Terminated");
    // ...and the next session's statement answers: the abandoned one did not
    // take the worker in between.
    expect(&mut after, SUCCESS, "the RUN queued behind the abandoned one");
    expect(&mut after, RECORD, "its row");
    expect(&mut after, SUCCESS, "its PULL");
    assert!(sent.elapsed() < ANSWERS_WITHIN, "the worker came back after {:?}", sent.elapsed());
}

// ─── tx_timeout ─────────────────────────────────────────────────────────────

fn begin(sock: &mut Stream, extra: &[(&str, Value)]) {
    sock.write_all(&msg(BEGIN, vec![map(extra)])).expect("begin");
    expect(sock, SUCCESS, "BEGIN");
}

/// A driver's `tx_timeout`, accepted and not acted on before (from M4), is a
/// bound on the transaction: a statement running past it is stopped, and one
/// sent after it has passed is refused, the transaction rolled back.
#[test]
fn a_transaction_past_its_tx_timeout_is_cancelled() {
    let addr = serve(0);
    let mut sock = open(addr, ANSWERS_WITHIN * 2);

    // Running past it. The clock starts before BEGIN is sent: the server
    // starts the transaction's deadline while it handles BEGIN, before its
    // SUCCESS is read here, and counts it in whole milliseconds, so the
    // deadline can fall a fraction of one short of BEGIN + 400 ms.
    let started = Instant::now();
    begin(&mut sock, &[("tx_timeout", Value::Int(400))]);
    send_run(&mut sock, SLOW, &[]);
    let (code, took) = stopped(&mut sock, started);
    assert_eq!(code, "Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration");
    assert!(took >= Duration::from_millis(399) && took < ANSWERS_WITHIN, "stopped after {took:?}");
    reset(&mut sock);

    // Idle past it: the next statement is refused, and nothing it buffered
    // survives.
    begin(&mut sock, &[("tx_timeout", Value::Int(200))]);
    assert_eq!(answered(&mut sock, "CREATE (:Inside) RETURN 1 AS n"), vec![vec![Value::Int(1)]]);
    std::thread::sleep(Duration::from_millis(400));
    send_run(&mut sock, "RETURN 2 AS n", &[]);
    let (code, _) = stopped(&mut sock, Instant::now());
    assert_eq!(code, "Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration");
    reset(&mut sock);
    assert_eq!(answered(&mut sock, "MATCH (n:Inside) RETURN count(n) AS n"), vec![vec![Value::Int(0)]]);

    // An autocommit statement carries its own.
    let started = Instant::now();
    send_run(&mut sock, SLOW, &[("tx_timeout", Value::Int(300))]);
    let (code, took) = stopped(&mut sock, started);
    assert_eq!(code, "Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration");
    assert!(took < ANSWERS_WITHIN, "stopped after {took:?}");
    reset(&mut sock);

    // A malformed one is refused by name, not dropped.
    sock.write_all(&msg(BEGIN, vec![map(&[("tx_timeout", s("soon"))])])).expect("begin");
    let f = expect(&mut sock, FAILURE, "a malformed tx_timeout");
    assert_eq!(code_of(&f), "Neo.ClientError.Request.Invalid");
    reset(&mut sock);
}

/// A driver may shorten the bound, never lengthen it: a `tx_timeout` past the
/// server's statement timeout is held to the statement timeout.
#[test]
fn a_tx_timeout_cannot_lengthen_the_statement_timeout() {
    let timeout = Duration::from_secs(1);
    let addr = serve(timeout.as_secs());
    let mut sock = open(addr, timeout + ANSWERS_WITHIN);
    begin(&mut sock, &[("tx_timeout", Value::Int(600_000))]);
    let started = Instant::now();
    send_run(&mut sock, SLOW, &[]);
    let (code, took) = stopped(&mut sock, started);
    assert_eq!(code, "Neo.ClientError.Transaction.TransactionTimedOut", "the server's bound, not the client's");
    assert!(took < timeout + ANSWERS_WITHIN, "stopped after {took:?}");
}

// ─── A session that ends while its statement runs ───────────────────────────

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dirs(PathBuf);

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-stop-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons", "secrets"] {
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

/// A security administrator and a reader of realm 1. The server serves TLS,
/// as a deployment does, and the administrator's statements come over it
/// with `admin_step_up` off.
fn secured(d: &Dirs) -> SecurityConfig {
    SecurityConfig::parse(&secured_text(d)).expect("the test configuration parses")
}

/// [`secured`]'s configuration file, to add to.
fn secured_text(d: &Dirs) -> String {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.p("secrets/pw.phc"), format!("{phc}\n")).expect("write");
    let verifier = format!("'file:{}'", d.p("secrets/pw.phc").display());
    let mut text = format!(
        "[auth]\nadmin_step_up = false\n\n\
         {}\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n",
        pki().tls_section(),
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
    );
    for (who, realms, roles) in [("sec", "[]", "[\"security_admin\"]"), ("alice", "[1]", "[\"reader\"]")] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {verifier}\nrealms = {realms}\nroles = {roles}\n"
        ));
    }
    text
}

/// A statement timeout is on unless an operator turns it off (decision D8:
/// thirty minutes), and turning it off is a weakened default, reported by
/// name like every other limit turned off.
#[test]
fn a_server_with_no_statement_timeout_reports_a_weakened_default() {
    let d = Dirs::new("weakened");
    let loopback: SocketAddr = "127.0.0.1:7687".parse().expect("addr");
    let default = secured(&d);
    assert_eq!(default.limits.statement_timeout_secs, 30 * 60, "thirty minutes when none is named");
    let w = default.weakened(loopback);
    assert!(!w.iter().any(|l| l.contains("statement_timeout")), "the default weakens nothing: {w:?}");
    let none = SecurityConfig::parse(&format!("{}\n[limits]\nstatement_timeout_seconds = 0\n", secured_text(&d)))
        .expect("parses");
    let w = none.weakened(loopback);
    assert!(
        w.iter().any(|l| l.starts_with("limits.statement_timeout_seconds = 0")),
        "no statement timeout is not reported: {w:?}"
    );
    assert_ne!(default.digest(), none.digest(), "the timeout is part of the recorded configuration");
}

fn logged_on(addr: SocketAddr, who: &str, patience: Duration) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(patience)).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(HELLO, vec![map(&[("user_agent", s("stop-test/1"))])])).expect("hello");
    expect(&mut sock, SUCCESS, "HELLO");
    sock.write_all(&msg(
        LOGON,
        vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    expect(&mut sock, SUCCESS, "LOGON");
    sock
}

/// `REVOKE SESSIONS` ends a principal's sessions at their next statement; a
/// statement already running is stopped by the watchdog as it runs, and is
/// answered as the revocation.
#[test]
fn a_running_statement_of_a_revoked_session_is_cancelled() {
    let d = Dirs::new("revoke");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let sec = secured(&d);
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let at_rest = engram_store::AtRest::new(ring, Arc::new(engram_server::unix_ms));
    let store = Store::with_at_rest(at_rest);
    let cfg = ServerConfig {
        // Two workers, so the administrator is not queued behind the
        // statement it ends: connections are pinned by their order.
        workers: 2,
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(30)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (store, Realm(1), Namespace(1)), cfg);
    });
    let mut alice = logged_on(addr, "alice", ANSWERS_WITHIN * 2);
    let mut sec = logged_on(addr, "sec", ANSWERS_WITHIN * 2);
    send_run(&mut alice, SLOW, &[]);
    std::thread::sleep(Duration::from_millis(300));
    let revoked = Instant::now();
    sec.write_all(&{
        let mut b = msg(RUN, vec![Pack::Value(s("REVOKE SESSIONS FOR USER 'alice'")), map(&[]), map(&[])]);
        b.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
        b
    })
    .expect("revoke");
    expect(&mut sec, SUCCESS, "REVOKE SESSIONS");
    let (code, took) = stopped(&mut alice, revoked);
    assert_eq!(code, "Neo.ClientError.Security.Unauthorized", "answered as the revocation");
    assert!(took < ANSWERS_WITHIN, "it ran {took:?} past its session's revocation");
}

// ─── A realm's own statement timeout ────────────────────────────────────────

/// Two tenants, `alice` reading realm 1 and `bob` reading realm 2, with
/// realm 2's statements held to a timeout of its own of `realm_two_secs`
/// (`[[limits.realm]]`) and the server's left at its thirty minutes. No
/// audit trail is kept: the watchdog is what is under test, and no reply
/// waits for a record. The server serves TLS, as a deployment does.
fn two_tenants(d: &Dirs, realm_two_secs: u64) -> SecurityConfig {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.p("secrets/pw.phc"), format!("{phc}\n")).expect("write");
    let verifier = format!("'file:{}'", d.p("secrets/pw.phc").display());
    let mut text = format!(
        "{}\n\
         [[namespace]]\nrealm = 2\nnamespace = 1\n\n\
         [[limits.realm]]\nrealm = 2\nstatement_timeout_seconds = {realm_two_secs}\n\n\
         [[auth.role]]\nname = \"one\"\n\
         [[auth.grant]]\nrole = \"one\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.role]]\nname = \"two\"\n\
         [[auth.grant]]\nrole = \"two\"\naction = \"read\"\nresource = \"realm:2\"\n",
        pki().tls_section()
    );
    for (who, realms, roles) in [("alice", "[1]", "[\"one\"]"), ("bob", "[2]", "[\"two\"]")] {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {verifier}\nrealms = {realms}\nroles = {roles}\n"
        ));
    }
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

/// Whether nothing has come back on `sock` and its connection is still
/// open: its statement is still running.
fn unanswered(sock: &mut Stream, patience: Duration) -> bool {
    let answered = sock.answered_within(Duration::from_millis(50));
    sock.set_read_timeout(Some(patience)).expect("timeout");
    matches!(answered, Ok(false))
}

/// An in-process connection, as the embedded library holds one, and the
/// messages it has been sent and not yet read.
struct InProcess(Connection, VecDeque<(u8, Vec<Value>)>);

impl InProcess {
    /// A connection to `host` logged on as `who`.
    fn logged_on(host: &Host, who: &str, patience: Duration) -> InProcess {
        let mut c = InProcess(host.connect().expect("an in-process connection"), VecDeque::new());
        c.0.send(DRIVER_HANDSHAKE.to_vec()).expect("handshake");
        assert_eq!(c.0.recv_timeout(patience).expect("version").len(), 4, "the version");
        c.0.send(msg(HELLO, vec![map(&[("user_agent", s("stop-test/1"))])])).expect("hello");
        c.expect(SUCCESS, "HELLO", patience);
        c.0.send(msg(
            LOGON,
            vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])],
        ))
        .expect("logon");
        c.expect(SUCCESS, "LOGON", patience);
        c
    }

    /// The next message, or `None` when nothing came within `patience`.
    fn next(&mut self, patience: Duration) -> Option<(u8, Vec<Value>)> {
        while self.1.is_empty() {
            let bytes = self.0.recv_timeout(patience).ok()?;
            let (mut payload, mut at) = (Vec::new(), 0);
            while at + 2 <= bytes.len() {
                let size = usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]));
                at += 2;
                if size == 0 {
                    if !payload.is_empty() {
                        let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                            panic!("an undecodable message");
                        };
                        self.1.push_back((tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect()));
                        payload.clear();
                    }
                    continue;
                }
                payload.extend_from_slice(&bytes[at..at + size]);
                at += size;
            }
        }
        self.1.pop_front()
    }

    fn expect(&mut self, tag: u8, what: &str, patience: Duration) -> Vec<Value> {
        match self.next(patience) {
            Some((t, f)) if t == tag => f,
            Some((t, f)) => panic!("{what}: expected 0x{tag:02X}, got 0x{t:02X} {f:?}"),
            None => panic!("{what}: no answer in-process — the statement was not stopped"),
        }
    }
}

/// A realm's own statement timeout (decision D8) stops that realm's
/// statements and no other realm's, over Bolt and in-process alike. Realm
/// 2's bound of one second stops bob's statements where the server's thirty
/// minutes would not, while alice's, started beside them in realm 1, runs on
/// under the server's bound — until her RESET stops it, so that it is
/// answered as a RESET, never as a timeout.
#[test]
fn a_realms_own_statement_timeout_bounds_its_statements_and_no_other_realms() {
    let d = Dirs::new("realm-timeout");
    let own = Duration::from_secs(1);
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        ServerConfig {
            // Two tenants are served, so each realm's sessions hold at most
            // two of the three workers: alice's statement and both of bob's
            // run side by side.
            workers: 3,
            security: Some(Arc::new(two_tenants(&d, own.as_secs()))),
            read_timeout: Some(Duration::from_secs(30)),
            ..ServerConfig::default()
        },
        HostOptions::default(),
    )
    .expect("the host boots");
    let addr = host
        .serve(TcpListener::bind("127.0.0.1:0").expect("bind"))
        .expect("serve")
        .local_addr();
    let patience = own + ANSWERS_WITHIN;
    let mut alice = logged_on(addr, "alice", patience * 2);
    let mut bob = logged_on(addr, "bob", patience);
    let mut embedded = InProcess::logged_on(&host, "bob", patience);

    let started = Instant::now();
    send_run(&mut alice, SLOW, &[]);
    send_run(&mut bob, SLOW, &[]);
    let mut bytes = msg(RUN, vec![Pack::Value(s(SLOW)), map(&[]), map(&[])]);
    bytes.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    embedded.0.send(bytes).expect("run");
    let (code, took) = stopped(&mut bob, started);
    assert_eq!(
        code, "Neo.ClientError.Transaction.TransactionTimedOut",
        "realm 2's statement is stopped at its realm's own bound"
    );
    // Its deadline is counted in whole milliseconds from its start.
    assert!(took + Duration::from_millis(1) >= own, "stopped before its realm's bound: {took:?}");
    assert!(took < patience, "it ran {took:?} against its realm's bound of {own:?}");
    let f = embedded.expect(FAILURE, "the in-process RUN", patience);
    let took = started.elapsed();
    assert_eq!(
        code_of(&f),
        "Neo.ClientError.Transaction.TransactionTimedOut",
        "in-process, realm 2's statement is stopped at its realm's own bound too"
    );
    assert!(took < patience, "in-process it ran {took:?} against its realm's bound of {own:?}");
    embedded.expect(IGNORED, "its PULL", patience);

    // Realm 1's statement, started with them, runs on: the bound is realm
    // 2's alone.
    assert!(unanswered(&mut alice, patience * 2), "realm 1's statement was answered when realm 2's bound passed");
    std::thread::sleep(own);
    assert!(unanswered(&mut alice, patience * 2), "realm 1's statement was answered past twice realm 2's bound");
    let sent = Instant::now();
    alice.write_all(&msg(RESET, vec![])).expect("reset");
    let (code, took) = stopped(&mut alice, sent);
    assert_eq!(code, "Neo.ClientError.Transaction.Terminated", "realm 1's statement ran until its RESET");
    expect(&mut alice, SUCCESS, "the RESET");
    assert!(took < ANSWERS_WITHIN, "it ran {took:?} past its RESET");

    // Every session goes on.
    reset(&mut bob);
    assert_eq!(answered(&mut bob, "RETURN 1 AS n"), vec![vec![Value::Int(1)]]);
    assert_eq!(answered(&mut alice, "RETURN 2 AS n"), vec![vec![Value::Int(2)]]);
    embedded.0.send(msg(RESET, vec![])).expect("reset");
    embedded.expect(SUCCESS, "the in-process RESET", patience);
    drop((alice, bob, embedded));
    assert!(host.shutdown(Duration::from_secs(10)).complete(), "the host stopped");
}

/// A server built from a configuration file holds its statements to the
/// file's timeout (`[limits] statement_timeout_seconds`), whatever timeout
/// it was built with beside it: a statement past the file's one second is
/// stopped and answered as a timeout.
#[test]
fn a_statement_past_the_timeout_its_configuration_file_sets_is_cancelled() {
    let d = Dirs::new("filed");
    let sec = SecurityConfig::parse(&format!("{}\n[limits]\nstatement_timeout_seconds = 1\n", secured_text(&d)))
        .expect("parses");
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("ring");
    let store = Store::with_at_rest(engram_store::AtRest::new(ring, Arc::new(engram_server::unix_ms)));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        workers: 1,
        security: Some(Arc::new(sec)),
        // The bound a server without a file would hold to, and this one,
        // serving from one, does not.
        statement_timeout: Some(Duration::from_secs(30 * 60)),
        read_timeout: Some(Duration::from_secs(30)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, move || (store, Realm(1), Namespace(1)), cfg);
    });
    let timeout = Duration::from_secs(1);
    let patience = timeout + ANSWERS_WITHIN;
    let mut alice = logged_on(addr, "alice", patience + ANSWERS_WITHIN);
    let started = Instant::now();
    send_run(&mut alice, SLOW, &[]);
    let (code, took) = stopped(&mut alice, started);
    assert_eq!(code, "Neo.ClientError.Transaction.TransactionTimedOut", "a timeout is answered as Neo4j answers one");
    assert!(took >= timeout, "it was stopped before the file's timeout: {took:?}");
    assert!(took < patience, "it ran {took:?} against the file's timeout of {timeout:?}");
    // The session goes on once reset.
    reset(&mut alice);
    assert_eq!(answered(&mut alice, "RETURN 2 AS n"), vec![vec![Value::Int(2)]]);
}
