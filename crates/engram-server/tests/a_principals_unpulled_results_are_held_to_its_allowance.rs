#![allow(clippy::disallowed_methods)]
//! The server holds each principal's unpulled results to `[limits]
//! unpulled_results_mb` (remediation plan M40): the configuration reaches
//! every session, a result past a principal's allowance is refused by name on
//! another of its connections, and pulling the first lets the next in.
//! `unpulled_results_count_against_their_principal_and_are_released_at_logoff`
//! (engram-bolt) holds the session's half; this holds the server's wiring.
//!
//! Pulling a result does not give its memory back: its records are encoded
//! bytes then, waiting for the connection's writer. A client that pipelines
//! RUN and PULL and never reads its socket would park them there without
//! bound, each result charged and released in turn. So a result stays
//! charged until the writer has written the reply that ended its stream —
//! however the stream ended: its last record pulled, a RESET with one record
//! still to pull, or the client closing its sending side and keeping the
//! socket open. And no longer: a client paging through a large result holds
//! what it has not read and, of what it has, only each record's place in the
//! result until the result ends.
//!
//! A server with no security configuration has no principal to charge: its
//! sessions' results are held together, to one allowance of their own.
//!
//! The servers here are reached over the harness's TLS, as a deployment's
//! are. A database with no security configuration has no `[tls]` to serve a
//! socket with, so its sessions are reached as an embedding reaches its own:
//! in-process, where every session is held to the same ledger a socket's is.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack, result_bytes};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::host::{Connection, Host, HostOptions};
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A directory of verifier files, removed on drop.
struct Secrets(PathBuf);

impl Secrets {
    fn new() -> Secrets {
        let d = std::env::temp_dir().join(format!(
            "engram-srv-m40-{}-{}",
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

/// A reader, alice, whose results awaiting PULL may hold `unpulled_mb` MiB,
/// and the harness's `[tls]`.
fn config(secrets: &Secrets, unpulled_mb: u64) -> SecurityConfig {
    let text = format!(
        "[limits]\nunpulled_results_mb = {unpulled_mb}\n\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.local]]\nsubject = \"alice\"\nverifier = \"{}\"\nrealms = [1]\nroles = [\"reader\"]\n\n{}",
        secrets.verifier("alice"),
        pki().tls_section(),
    );
    SecurityConfig::parse(&text).expect("the test configuration parses")
}

fn serve(security: SecurityConfig) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        security: Some(Arc::new(security)),
        read_timeout: Some(Duration::from_secs(20)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

/// A database with no security configuration, whose sessions may leave
/// `unpulled_mb` MiB of results unpulled, together: an embedding's, which
/// its program reaches in-process ([`InProcess`]).
fn unauthenticated(unpulled_mb: u64) -> Host {
    let cfg = ServerConfig {
        unpulled_results_mb: unpulled_mb,
        read_timeout: Some(Duration::from_secs(20)),
        ..ServerConfig::default()
    };
    Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("the host boots")
}

/// An in-process connection as a byte stream, so the socket's helpers drive
/// it: what is written goes to the workers as a socket's reader sends it,
/// and its replies are read in the order they were produced.
struct InProcess {
    c: Connection,
    ahead: Vec<u8>,
}

impl InProcess {
    fn to(host: &Host) -> InProcess {
        InProcess {
            c: host.connect().expect("an in-process connection"),
            ahead: Vec::new(),
        }
    }
}

impl Read for InProcess {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.ahead.is_empty() {
            self.ahead = self.c.recv_timeout(Duration::from_secs(20)).map_err(std::io::Error::other)?;
        }
        let n = out.len().min(self.ahead.len());
        out[..n].copy_from_slice(&self.ahead[..n]);
        self.ahead.drain(..n);
        Ok(n)
    }
}

impl Write for InProcess {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.c.send(bytes.to_vec()).map_err(std::io::Error::other)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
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

/// The next message: its tag and its first field as a map.
fn read_one(sock: &mut impl Read) -> (u8, BTreeMap<String, Value>) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("a message");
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
            return (tag, m);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("a chunk");
        payload.extend_from_slice(&chunk);
    }
}

fn log_on(addr: SocketAddr) -> Stream {
    let deadline = Instant::now() + Duration::from_secs(10);
    let sock = loop {
        match engram_test_tls::stream(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("connect: {e}"),
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
    log_on_over(sock)
}

/// `sock` through the handshake, HELLO, and a LOGON as alice.
fn log_on_over<S: Read + Write>(mut sock: S) -> S {
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70, "HELLO");
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", s("basic")), ("principal", s("alice")), ("credentials", s("pw"))])],
    ))
    .expect("logon");
    assert_eq!(read_one(&mut sock).0, 0x70, "LOGON");
    sock
}

/// RUN `q`, pulling nothing: `None` when its result is open, else the
/// failure's code (and the session is RESET).
fn run(sock: &mut (impl Read + Write), q: &str) -> Option<String> {
    sock.write_all(&msg(0x10, vec![Pack::Value(s(q)), map(&[]), map(&[])])).expect("run");
    match read_one(sock) {
        (0x70, _) => None,
        (0x7F, m) => {
            sock.write_all(&msg(0x0F, vec![])).expect("reset");
            assert_eq!(read_one(sock).0, 0x70, "RESET");
            match m.get("code") {
                Some(Value::Str(c)) => Some(c.clone()),
                other => panic!("a failure with no code: {other:?}"),
            }
        }
        (tag, m) => panic!("RUN was answered {tag:#x} {m:?}"),
    }
}

fn pull_all(sock: &mut (impl Read + Write)) -> usize {
    sock.write_all(&msg(0x3F, vec![map(&[("n", Value::Int(-1))])])).expect("pull");
    let mut records = 0;
    loop {
        match read_one(sock) {
            (0x71, _) => records += 1,
            (0x70, _) => return records,
            (tag, m) => panic!("PULL was answered {tag:#x} {m:?}"),
        }
    }
}

/// PULL `n` records of the open stream, leaving more to come: how many came.
fn pull_some(sock: &mut Stream, n: usize) -> usize {
    sock.write_all(&msg(0x3F, vec![map(&[("n", Value::Int(n as i64))])])).expect("pull");
    let mut records = 0;
    loop {
        match read_one(sock) {
            (0x71, _) => records += 1,
            (0x70, m) => {
                assert_eq!(m.get("has_more"), Some(&Value::Bool(true)), "the PULL left records to come");
                return records;
            }
            (tag, m) => panic!("PULL was answered {tag:#x} {m:?}"),
        }
    }
}

/// A statement whose result is about three quarters of a MiB, by the
/// estimate the server holds results at.
fn three_quarters_of_a_mib() -> (String, usize) {
    let q = |n: usize| format!("UNWIND range(1, {n}) AS i RETURN i, 'a row with some text in it' AS s");
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let bytes = |n: usize| result_bytes(&run_stmt(&g, &parse_any(&q(n)).expect("parse"), BTreeMap::new()).expect("run"));
    let n = (3 << 18) / (bytes(1000) / 1000);
    let held = bytes(n);
    assert!(
        held > 1 << 19 && held <= 1 << 20,
        "the statement holds {held} bytes: one must fit a MiB and two must not"
    );
    (q(n), n)
}

#[test]
fn a_principals_unpulled_results_are_held_to_its_allowance() {
    let (query, rows) = three_quarters_of_a_mib();
    let secrets = Secrets::new();
    let addr = serve(config(&secrets, 1));
    let (mut first, mut second) = (log_on(addr), log_on(addr));
    assert_eq!(run(&mut first, &query), None, "alice's first result fits her allowance");
    assert_eq!(
        run(&mut second, &query).as_deref(),
        Some("Neo.TransientError.General.MemoryPoolOutOfMemoryError"),
        "a second result past alice's one MiB of unpulled results was kept for her on another connection"
    );
    assert_eq!(pull_all(&mut first), rows);
    assert_eq!(run(&mut second, &query), None, "pulled, her first result no longer holds her allowance");
    assert_eq!(pull_all(&mut second), rows);
}

#[test]
fn an_unauthenticated_servers_unpulled_results_are_held_to_an_allowance() {
    let (query, rows) = three_quarters_of_a_mib();
    let host = unauthenticated(1);
    // Two connections, which no LOGON tells apart: the server authenticates
    // nobody.
    let (mut first, mut second) = (log_on_over(InProcess::to(&host)), log_on_over(InProcess::to(&host)));
    assert_eq!(run(&mut first, &query), None, "the first result fits the allowance");
    assert_eq!(
        run(&mut second, &query).as_deref(),
        Some("Neo.TransientError.General.MemoryPoolOutOfMemoryError"),
        "a second result past the one MiB of unpulled results the server's sessions may hold was kept on \
         another connection: with no security configuration, a client parked results without bound"
    );
    assert_eq!(pull_all(&mut first), rows);
    assert_eq!(run(&mut second, &query), None, "pulled, the first result no longer holds the allowance");
    assert_eq!(pull_all(&mut second), rows);
    drop((first, second));
    assert!(host.shutdown(Duration::from_secs(10)).complete());
}

#[test]
fn an_auth_off_servers_sessions_are_held_to_the_files_allowance() {
    let (query, rows) = three_quarters_of_a_mib();
    // A configuration file that turns authentication off: its sessions
    // authenticate nobody, and are held together to the file's one MiB —
    // not to the gibibyte a server with no file holds them to. And the
    // harness's `[tls]`.
    let off = SecurityConfig::parse(&format!(
        "[auth]\nmode = \"off\"\n[limits]\nunpulled_results_mb = 1\n\n{}",
        pki().tls_section()
    ))
    .expect("the test configuration parses");
    let addr = serve(off);
    let (mut first, mut second) = (log_on(addr), log_on(addr));
    assert_eq!(run(&mut first, &query), None, "the first result fits the file's allowance");
    assert_eq!(
        run(&mut second, &query).as_deref(),
        Some("Neo.TransientError.General.MemoryPoolOutOfMemoryError"),
        "a second result past the file's one MiB of unpulled results was kept on another connection: a \
         server whose file turns authentication off held its sessions to some other allowance, or to none"
    );
    assert_eq!(pull_all(&mut first), rows);
    assert_eq!(run(&mut second, &query), None, "pulled, the first result no longer holds the allowance");
    assert_eq!(pull_all(&mut second), rows);
}

#[test]
fn no_allowance_on_an_unauthenticated_server_is_a_weakened_default() {
    assert!(
        engram_server::unpulled_results_weakened(0).is_some_and(|w| w.starts_with("unpulled_results_mb = 0")),
        "no bound on an unauthenticated server's unpulled results is not reported as weakened"
    );
    assert_eq!(engram_server::unpulled_results_weakened(1), None, "a bound is reported as weakened");
    assert_eq!(
        ServerConfig::default().unpulled_results_mb,
        engram_server::config::DEFAULT_UNPULLED_RESULTS_MB,
        "a server with no security configuration is bound by default"
    );
}

#[test]
fn no_allowance_is_a_weakened_default() {
    let secrets = Secrets::new();
    let loopback: SocketAddr = "127.0.0.1:7687".parse().expect("addr");
    let weakened = config(&secrets, 0).weakened(loopback);
    assert!(
        weakened.iter().any(|w| w.starts_with("limits.unpulled_results_mb = 0")),
        "no bound on unpulled results is not reported as weakened: {weakened:?}"
    );
    assert!(
        !config(&secrets, 1).weakened(loopback).iter().any(|w| w.contains("unpulled_results_mb")),
        "a bound is reported as weakened"
    );
}

/// A statement whose result is about three quarters of `mib` MiB by the
/// estimate the server holds results at, in rows of a kilobyte each — so its
/// records, encoded, are tens of megabytes: more than a loopback socket's
/// buffers take from a writer whose client is not reading.
fn three_quarters_of(mib: usize) -> (String, usize) {
    let text = "x".repeat(1000);
    let q = |n: usize| format!("UNWIND range(1, {n}) AS i RETURN i, '{text}' AS s");
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let bytes = |n: usize| result_bytes(&run_stmt(&g, &parse_any(&q(n)).expect("parse"), BTreeMap::new()).expect("run"));
    let n = (mib << 20) * 3 / 4 / (bytes(100) / 100);
    let held = bytes(n);
    assert!(
        held > mib << 19 && held <= mib << 20,
        "the statement holds {held} bytes: one must fit {mib} MiB and two must not"
    );
    (q(n), n)
}

#[test]
fn a_result_pulled_and_never_read_stays_charged_until_it_is_written() {
    const ALLOWANCE_MIB: usize = 48;
    let (query, rows) = three_quarters_of(ALLOWANCE_MIB);
    let secrets = Secrets::new();
    let addr = serve(config(&secrets, ALLOWANCE_MIB as u64));
    let mut alice = log_on(addr);
    // Pipelined, and nothing read: each result is pulled to its end, so
    // neither is an unpulled result when the next statement runs.
    let run_and_pull = || {
        let mut b = msg(0x10, vec![Pack::Value(s(&query)), map(&[]), map(&[])]);
        b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
        b
    };
    let mut pipeline = run_and_pull();
    pipeline.extend(run_and_pull());
    alice.write_all(&pipeline).expect("pipeline");

    // The first result is hers: run, and pulled whole.
    assert_eq!(read_one(&mut alice).0, 0x70, "the first RUN");
    let mut records = 0;
    loop {
        match read_one(&mut alice) {
            (0x71, _) => records += 1,
            (0x70, _) => break,
            (tag, m) => panic!("the first PULL was answered {tag:#x} {m:?}"),
        }
    }
    assert_eq!(records, rows);
    // The second was run while the first's records still waited to be
    // written: together they pass her allowance.
    let (tag, m) = read_one(&mut alice);
    assert_eq!(
        (tag, m.get("code")),
        (0x7F, Some(&s("Neo.TransientError.General.MemoryPoolOutOfMemoryError"))),
        "a second result was kept while the first's records were still unwritten: a client that pulls and \
         never reads its socket parks results in its connection's writer without bound"
    );
    assert_eq!(read_one(&mut alice).0, 0x7E, "the PULL behind the refused RUN");
    alice.write_all(&msg(0x0F, vec![])).expect("reset");
    assert_eq!(read_one(&mut alice).0, 0x70, "RESET");
    // Written — she has read it — the first result holds nothing of her
    // allowance, on this connection or another.
    let mut other = log_on(addr);
    assert_eq!(run(&mut other, &query), None, "a result its client has read to the end is still charged");
    assert_eq!(pull_all(&mut other), rows);
    assert_eq!(run(&mut alice, &query), None);
    assert_eq!(pull_all(&mut alice), rows);
}

/// Everything `sock` is sent until the server closes the connection.
fn drain(sock: &mut Stream) -> usize {
    let mut buf = vec![0u8; 1 << 16];
    let mut total = 0;
    loop {
        match sock.read(&mut buf) {
            Ok(0) => return total,
            Ok(n) => total += n,
            Err(e) => panic!("the connection failed before the server closed it: {e}"),
        }
    }
}

#[test]
fn a_result_pulled_in_part_and_reset_stays_charged_until_it_is_written() {
    const ALLOWANCE_MIB: usize = 48;
    let (query, rows) = three_quarters_of(ALLOWANCE_MIB);
    let secrets = Secrets::new();
    let addr = serve(config(&secrets, ALLOWANCE_MIB as u64));
    let mut alice = log_on(addr);
    // All but one record pulled, in two halves. One record is read, so the
    // first PULL has been answered — a RESET sent before the server reached
    // the statement would cancel it — and no more: megabytes of records wait
    // for the writer. Two PULLs, because a kernel may take one write whole
    // however large it is (Windows does): the second half then waits behind
    // the first with the writer on every platform.
    let run_q = || msg(0x10, vec![Pack::Value(s(&query)), map(&[]), map(&[])]);
    let half = rows / 2;
    let mut pipeline = run_q();
    pipeline.extend(msg(0x3F, vec![map(&[("n", Value::Int(half as i64))])]));
    alice.write_all(&pipeline).expect("pipeline");
    let first = read_one(&mut alice);
    assert_eq!(first.0, 0x70, "the first RUN: {first:?}");
    assert_eq!(read_one(&mut alice).0, 0x71, "its first record");
    // Then the second half, a RESET, which drops the stream with one record
    // still to pull, and the same statement again.
    let mut pipeline = msg(0x3F, vec![map(&[("n", Value::Int((rows - half) as i64 - 1))])]);
    pipeline.extend(msg(0x0F, vec![]));
    pipeline.extend(run_q());
    pipeline.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    alice.write_all(&pipeline).expect("pipeline");

    for _ in 0..half - 1 {
        assert_eq!(read_one(&mut alice).0, 0x71, "a record");
    }
    assert_eq!(read_one(&mut alice).0, 0x70, "the first PULL, with more to come");
    for _ in 0..rows - half - 1 {
        assert_eq!(read_one(&mut alice).0, 0x71, "a record");
    }
    assert_eq!(read_one(&mut alice).0, 0x70, "the second PULL, with more to come");
    assert_eq!(read_one(&mut alice).0, 0x70, "RESET");
    let (tag, m) = read_one(&mut alice);
    assert_eq!(
        (tag, m.get("code")),
        (0x7F, Some(&s("Neo.TransientError.General.MemoryPoolOutOfMemoryError"))),
        "a second result was kept behind a RESET while the first's records were still unwritten: RUN, \
         PULL all but one, RESET, never read — and every result is parked with the writer"
    );
    assert_eq!(read_one(&mut alice).0, 0x7E, "the PULL behind the refused RUN");
    alice.write_all(&msg(0x0F, vec![])).expect("reset");
    assert_eq!(read_one(&mut alice).0, 0x70, "RESET");
    // Read, the records hold nothing.
    assert_eq!(run(&mut alice, &query), None, "records their client has read are still charged");
    assert_eq!(pull_all(&mut alice), rows);
}

#[test]
fn a_connection_that_stops_sending_with_records_unread_leaves_them_charged() {
    const ALLOWANCE_MIB: usize = 48;
    let (query, rows) = three_quarters_of(ALLOWANCE_MIB);
    let secrets = Secrets::new();
    let addr = serve(config(&secrets, ALLOWANCE_MIB as u64));
    let mut gone = log_on(addr);
    // All but one record pulled, in two halves, and one record read — so the
    // statement has run: a connection that ends before the server reaches
    // its statement stops it — and then the client closes its sending side:
    // the server's reader sees the connection end and the session goes, with
    // its stream open and megabytes of its records waiting for a client that
    // still holds the socket. Two PULLs, because a kernel may take one write
    // whole however large it is (Windows does): the second half then waits
    // behind the first with the writer on every platform.
    let half = rows / 2;
    let mut pipeline = msg(0x10, vec![Pack::Value(s(&query)), map(&[]), map(&[])]);
    pipeline.extend(msg(0x3F, vec![map(&[("n", Value::Int(half as i64))])]));
    gone.write_all(&pipeline).expect("pipeline");
    assert_eq!(read_one(&mut gone).0, 0x70, "RUN");
    assert_eq!(read_one(&mut gone).0, 0x71, "its first record");
    gone.write_all(&msg(0x3F, vec![map(&[("n", Value::Int((rows - half) as i64 - 1))])])).expect("pull");
    // TLS's close_notify, then the socket's write half.
    gone.shutdown().expect("close the sending side");
    // Long enough for the session to have gone, were it going to give
    // anything back: the refusal below holds whenever it is asked.
    std::thread::sleep(Duration::from_secs(2));

    let mut other = log_on(addr);
    assert_eq!(
        run(&mut other, &query).as_deref(),
        Some("Neo.TransientError.General.MemoryPoolOutOfMemoryError"),
        "a session that went gave back the charge of records its connection's writer still holds: pull \
         most of a result, close the sending side, keep the socket — and the result is parked uncharged"
    );
    // Read to the end — the server closes once it has written everything —
    // they hold nothing.
    assert!(drain(&mut gone) > 1 << 20, "the unread records arrive once they are read");
    assert_eq!(run(&mut other, &query), None, "records written to a connection that has closed are still charged");
    assert_eq!(pull_all(&mut other), rows);
}

#[test]
fn a_partly_pulled_result_gives_back_what_its_client_has_read() {
    const ALLOWANCE_MIB: usize = 48;
    let (query, rows) = three_quarters_of(ALLOWANCE_MIB);
    let secrets = Secrets::new();
    let addr = serve(config(&secrets, ALLOWANCE_MIB as u64));
    let (mut alice, mut other) = (log_on(addr), log_on(addr));
    // All but one record pulled, and read: the stream is still open, and
    // what is left of it is one record.
    assert_eq!(run(&mut alice, &query), None);
    assert_eq!(pull_some(&mut alice, rows - 1), rows - 1);
    assert_eq!(
        run(&mut other, &query),
        None,
        "a result whose records its client has read, all but one, still held the whole of its charge: a \
         client paging through a large result holds its principal's allowance until its last page"
    );
    assert_eq!(pull_all(&mut other), rows);
    assert_eq!(pull_all(&mut alice), 1, "the last record is still there to pull");
}
