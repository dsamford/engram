// Real sockets, threads and a real clock: whether one tenant's statements
// hold up another's is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! More than one engine worker by default, and one realm held to a share of
//! them (remediation plan H11 part 4, decision D7), over a real socket.
//!
//! A statement runs on the engine worker that took it, and holds that worker
//! until it ends. With one worker by default, one tenant's long statement
//! held every other tenant's; with sessions pinned to a worker — by
//! `id % workers`, or by where their LOGON seated them — a session pinned
//! beside a neighbour's long statement waited behind it however many other
//! workers were idle. The default is a worker per CPU available; no
//! session is pinned, and whichever worker is idle takes the next session
//! with something to do; and while more than one tenant's realm is served —
//! counted as the server serves them, a realm declared by statement among
//! them — one realm's sessions run on at most `workers − 1` workers at once,
//! a tenant's administrator counted with its tenant. So one realm's long
//! statements never hold every worker, and a session of another realm, logged
//! on before them or after, is answered on the one they leave. That is the
//! share while two realms are served; with more, it divides the workers
//! further, so that any of them but one leave the last a worker
//! (`a_third_tenant_is_answered_while_two_neighbours_run_long_statements`).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_authz::LimitConfig;
use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

/// A statement that streams for longer than any test waits: 2.7 × 10¹⁰ rows
/// of a product of three lists, none of which satisfies its filter, so it
/// holds its worker and answers nothing until its client goes away.
const SLOW: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                    WITH a, b, c WHERE a + b + c < 0 RETURN count(*) AS n";

/// How long the quiet realm's `RETURN 1` may take at the 99th percentile
/// while its neighbour's statements run. A debug build on a loaded machine
/// answers in milliseconds; a worker held by the neighbour never answers.
const P99_BOUND: Duration = Duration::from_millis(500);

/// How long any one reply may take before the test calls it a stall.
const PATIENCE: Duration = Duration::from_secs(10);

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Dirs(PathBuf);

impl Dirs {
    fn new(tag: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-workers-{tag}-{}-{}",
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

/// Two tenants: realm 1 (the default coordinate), whose reader `alice` is
/// the noisy neighbour and whose administrator `tad` reads nothing, and
/// realm 2, whose reader `bob` is the quiet one; and `sam`, the server's
/// administrator. Realm 2's namespace is declared in the file when
/// `realm_two`, and otherwise served only once a statement declares it. An
/// audit trail is kept, so a LOGON's answer waits for its record, as a
/// default install's does. The server serves TLS, as a deployment does, and
/// `sam` administers over it with `admin_step_up` off. Realm 1 has as many
/// readers beside `alice` as its slow statements on `workers` workers take
/// ([`noisy_readers`]), each with `alice`'s rights.
fn config(d: &Dirs, realm_two: bool, workers: usize) -> SecurityConfig {
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(d.p("secrets/pw.phc"), format!("{phc}\n")).expect("write");
    let verifier = format!("'file:{}'", d.p("secrets/pw.phc").display());
    let mut text = format!(
        "[auth]\nadmin_step_up = false\nunauthenticated_per_source = 64\n\n\
         [keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n\n\
         {}\n\
         {}\
         [[auth.role]]\nname = \"one\"\n\
         [[auth.grant]]\nrole = \"one\"\naction = \"read\"\nresource = \"realm:1\"\n\
         [[auth.role]]\nname = \"two\"\n\
         [[auth.grant]]\nrole = \"two\"\naction = \"read\"\nresource = \"realm:2\"\n",
        lit(&d.p("conf/keystore")),
        lit(&d.p("conf/unlock")),
        lit(&d.p("audit")),
        lit(&d.p("beacons/beacons")),
        pki().tls_section(),
        if realm_two { "[[namespace]]\nrealm = 2\nnamespace = 1\n\n" } else { "" },
    );
    let noisy = noisy_readers(workers);
    let noisy = noisy.iter().map(|who| (who.as_str(), "[1]", "[\"one\"]"));
    for (who, realms, roles) in noisy.chain([
        ("bob", "[2]", "[\"two\"]"),
        ("tad", "[1]", "[\"tenant_admin:1\"]"),
        ("sam", "[]", "[\"server_admin\"]"),
    ]) {
        text.push_str(&format!(
            "[[auth.local]]\nsubject = \"{who}\"\nverifier = {verifier}\nrealms = {realms}\nroles = {roles}\n"
        ));
    }
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    assert_eq!(sec.limits.limits, LimitConfig::default(), "the slow statements are counted by the limits served by default");
    sec
}

/// The slow statements realm 1 runs on a server of `workers` workers: one a
/// worker, up to as many as a realm may have running at once
/// (`realm_concurrent_statements`). Past that the server refuses them, and no
/// realm holds more workers than it admits statements.
fn slow_statements(workers: usize) -> usize {
    match LimitConfig::default().realm_concurrent_statements as usize {
        0 => workers,
        most => workers.min(most),
    }
}

/// Realm 1's readers its slow statements are spread over, `alice` first: as many
/// as it takes for none to run more at once than one principal may
/// (`concurrent_statements`), which is fewer than a large host has workers.
fn noisy_readers(workers: usize) -> Vec<String> {
    let readers = match LimitConfig::default().concurrent_statements as usize {
        0 => 1,
        most => slow_statements(workers).div_ceil(most).max(1),
    };
    (1..=readers).map(|n| if n == 1 { "alice".to_string() } else { format!("alice{n}") }).collect()
}

/// A server with `workers` engine workers, serving both realms from its
/// file, on its own port.
fn serve(d: &Dirs, workers: usize) -> SocketAddr {
    serve_with(config(d, true, workers), workers)
}

fn serve_with(sec: SecurityConfig, workers: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        workers,
        // The share is judged here, of a pool that is these and no more: a
        // standby worker called for realm 2's session answers it whatever the
        // share does.
        standby_workers: Some(0),
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(60)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    addr
}

// ─── Wire ───────────────────────────────────────────────────────────────────

const HELLO: u8 = 0x01;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const LOGON: u8 = 0x6A;
const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;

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

/// The next message, or `None` when nothing came within the socket's read
/// timeout — a worker that never answered.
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
        None => panic!("{what}: no answer within {PATIENCE:?} — its worker is held by another realm's statement"),
    }
}

/// A connection the server answered the handshake of, and nothing more.
fn handshaken(addr: SocketAddr) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(PATIENCE)).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v)
        .expect("the version: no answer to the handshake — its worker is held by another realm's statement");
    sock
}

/// A connection past HELLO.
fn hello(addr: SocketAddr) -> Stream {
    let mut sock = handshaken(addr);
    sock.write_all(&msg(HELLO, vec![map(&[("user_agent", s("workers-test/1"))])])).expect("hello");
    expect(&mut sock, SUCCESS, "HELLO");
    sock
}

fn logon(who: &str) -> Vec<u8> {
    msg(LOGON, vec![map(&[("scheme", s("basic")), ("principal", s(who)), ("credentials", s("pw"))])])
}

/// A connection logged on as `who`.
fn open(addr: SocketAddr, who: &str) -> Stream {
    let mut sock = hello(addr);
    sock.write_all(&logon(who)).expect("logon");
    expect(&mut sock, SUCCESS, "LOGON");
    sock
}

/// RUN `query` with `params`, and PULL everything.
fn run(query: &str, params: &[(&str, Value)]) -> Vec<u8> {
    let mut bytes = msg(RUN, vec![Pack::Value(s(query)), map(params), map(&[])]);
    bytes.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    bytes
}

/// The rows of a statement that answers.
fn rows(sock: &mut Stream, what: &str) -> Vec<Vec<Value>> {
    expect(sock, SUCCESS, what);
    let mut rows = Vec::new();
    loop {
        match read_one(sock) {
            Some((RECORD, f)) => rows.push(match f.into_iter().next() {
                Some(Value::List(l)) => l.to_vec(),
                other => panic!("a record of {other:?}"),
            }),
            Some((SUCCESS, _)) => return rows,
            other => panic!("{what}: {other:?}"),
        }
    }
}

fn answered(sock: &mut Stream, query: &str) -> Vec<Vec<Value>> {
    sock.write_all(&run(query, &[])).expect("run");
    rows(sock, query)
}

/// A connection that logs on as `who` with `n` statements pipelined behind
/// its LOGON in one write — what a driver that does not wait for LOGON's
/// answer sends. Every answer must come back, and in the order asked: the
/// statements may be answered on another worker than the LOGON, while the
/// LOGON's answer is still waiting for its audit record on the worker that
/// answered it.
fn pipelined(addr: SocketAddr, who: &str, n: i64) -> Stream {
    let mut sock = hello(addr);
    let mut bytes = logon(who);
    for i in 0..n {
        bytes.extend(run("RETURN $i AS i", &[("i", Value::Int(i))]));
    }
    sock.write_all(&bytes).expect("logon and statements");
    expect(&mut sock, SUCCESS, "the pipelined LOGON");
    for i in 0..n {
        assert_eq!(
            rows(&mut sock, "a statement pipelined behind LOGON"),
            vec![vec![Value::Int(i)]],
            "statement {i} behind {who}'s LOGON answered out of order"
        );
    }
    sock
}

/// The positive control: nothing has come back for any of the neighbour's
/// statements, no SUCCESS, FAILURE or RECORD, and each connection is still open:
/// the statement is running, or waiting for a worker. So nothing stopped them to
/// make room while the quiet realm was measured — a statement refused, cancelled
/// or ended early would have let any bound pass. One answered is named with what
/// it was answered.
fn still_running(noisy: &mut [Stream]) {
    for (i, sock) in noisy.iter_mut().enumerate() {
        let said = match sock.answered_within(Duration::from_millis(50)) {
            Ok(false) => continue,
            Ok(true) => match read_one(sock) {
                Some((tag, fields)) => format!("0x{tag:02X} {fields:?}"),
                None => "a message cut short".to_string(),
            },
            Err(e) => format!("the connection closed: {e}"),
        };
        panic!("realm 1's slow statement {i} was answered: it did not hold its worker throughout ({said})");
    }
}

/// The 99th percentile of `n` round trips of `RETURN 1` on `sock`.
fn p99_of_return_1(sock: &mut Stream, n: usize) -> (Duration, Duration) {
    let mut took: Vec<Duration> = (0..n)
        .map(|_| {
            let t = Instant::now();
            assert_eq!(answered(sock, "RETURN 1"), vec![vec![Value::Int(1)]]);
            t.elapsed()
        })
        .collect();
    took.sort();
    (took[took.len() * 99 / 100 - 1], took[took.len() - 1])
}

/// Start [`SLOW`] on every one of `socks`, and give every worker that can
/// take one time to be inside it.
fn start_slow(socks: &mut [Stream]) {
    for sock in socks.iter_mut() {
        sock.write_all(&run(SLOW, &[])).expect("the slow statement");
    }
    std::thread::sleep(Duration::from_millis(300));
}

// ─── The tests ──────────────────────────────────────────────────────────────

/// One engine worker for each CPU the process may use. A worker runs one
/// statement at a time, so one is a server any statement can stall. The
/// CPUs the process may use are the server's count, never more than the
/// standard library's: on Windows the server's reads an affinity mask and a
/// job's CPU cap the standard library's does not, and elsewhere the two are
/// one (`tests/a_process_confined_to_fewer_cpus_sizes_itself_to_them.rs`
/// confines a process and holds the count to the confinement).
#[test]
fn the_default_is_an_engine_worker_per_cpu_available() {
    let cores = engram_server::available_cpus();
    let counted = std::thread::available_parallelism().map_or(1, |n| n.get());
    assert!(
        (1..=counted).contains(&cores),
        "the CPUs the process may use, {cores}, are at least one and at most the {counted} the standard library counts"
    );
    if !cfg!(windows) {
        assert_eq!(cores, counted, "off Windows the server's count is the standard library's");
    }
    assert_eq!(ServerConfig::default().workers, cores);
    assert_eq!(ServerConfig::from_env().workers, cores, "with ENGRAM_SERVER_WORKERS unset");
}

/// The G4 latency bound. Realm 1 opens a session per worker, over as many
/// principals as it takes ([`noisy_readers`]), and runs a
/// statement that does not end on every one of them; realm 2 logs on while
/// they run, and its `RETURN 1` is answered, its 99th percentile under
/// [`P99_BOUND`].
#[test]
fn a_long_statement_in_one_realm_does_not_stall_another_realms_short_query() {
    // The default, but at least two: with one worker any statement stalls
    // everything, which is what the default exists to avoid on a host with
    // more than one core.
    let workers = ServerConfig::default().workers.max(2);
    let d = Dirs::new("stall");
    let addr = serve(&d, workers);
    let readers = noisy_readers(workers);
    let mut noisy: Vec<Stream> = readers.iter().cycle().take(slow_statements(workers)).map(|who| open(addr, who)).collect();
    start_slow(&mut noisy);

    let mut quiet = open(addr, "bob");
    let (p99, max) = p99_of_return_1(&mut quiet, 100);
    assert!(
        p99 < P99_BOUND,
        "realm 2's RETURN 1 took {p99:?} at p99 (max {max:?}) beside realm 1's statements on {workers} workers"
    );
    still_running(&mut noisy);
}

/// A session logged on before its neighbour's long statements began is
/// answered beside them as one logged on after. Realm 2's pool comes first,
/// a session per worker, each in use; then realm 1 runs a statement that
/// does not end on as many sessions; then every one of realm 2's sessions
/// is answered, its 99th percentile under [`P99_BOUND`]. A session pinned to
/// the worker it was first served on waited behind whichever of realm 1's
/// statements that worker took.
#[test]
fn a_session_logged_on_before_a_neighbours_long_statements_is_still_answered() {
    let workers = 3;
    let d = Dirs::new("before");
    let addr = serve(&d, workers);
    let mut quiet: Vec<Stream> = (0..workers).map(|_| open(addr, "bob")).collect();
    for sock in &mut quiet {
        assert_eq!(answered(sock, "RETURN 1"), vec![vec![Value::Int(1)]]);
    }
    let mut noisy: Vec<Stream> = (0..workers).map(|_| open(addr, "alice")).collect();
    start_slow(&mut noisy);

    let mut took = Vec::new();
    for _ in 0..20 {
        for sock in &mut quiet {
            let t = Instant::now();
            assert_eq!(answered(sock, "RETURN 1"), vec![vec![Value::Int(1)]]);
            took.push(t.elapsed());
        }
    }
    took.sort();
    let p99 = took[took.len() * 99 / 100 - 1];
    assert!(
        p99 < P99_BOUND,
        "realm 2's sessions, logged on first, took {p99:?} at p99 (max {:?}) beside realm 1's statements",
        took[took.len() - 1]
    );
    still_running(&mut noisy);
}

/// The share never queues a session behind a busy worker while another is
/// idle. On three workers, realm 2 logs on two sessions; a connection that
/// never logs on is accepted; realm 1 logs on two and runs a statement that
/// does not end on each. Realm 2's third session is answered on the worker
/// realm 1 does not hold — though realm 2 has sessions beside both of realm
/// 1's statements, which held a realm to the workers it was already on once
/// it was on all but one, and made it wait on a busy one.
#[test]
fn a_realm_already_beside_its_neighbours_statements_is_answered_on_the_idle_worker() {
    let d = Dirs::new("idle");
    let addr = serve(&d, 3);
    let mut quiet = vec![open(addr, "bob"), open(addr, "bob")];
    let parked = handshaken(addr);
    let mut noisy = vec![open(addr, "alice"), open(addr, "alice")];
    start_slow(&mut noisy);

    let mut third = open(addr, "bob");
    let (p99, max) = p99_of_return_1(&mut third, 20);
    assert!(p99 < P99_BOUND, "realm 2's third session took {p99:?} at p99 (max {max:?}) with a worker idle");
    for sock in &mut quiet {
        assert_eq!(answered(sock, "RETURN 1"), vec![vec![Value::Int(1)]]);
    }
    still_running(&mut noisy);
    drop(parked);
}

/// The cap itself. On three workers, realm 1 logs on three sessions — the
/// third with statements pipelined behind its LOGON, so its answers are on
/// their way from more than one worker — and runs a statement that does not
/// end on each. A fourth sends its slow statement pipelined behind its
/// LOGON: the LOGON is answered at once, and the statement waits for its
/// realm's share rather than running on the worker the LOGON was answered
/// on. Realm 1 runs on two workers, and realm 2 is answered on the third.
#[test]
fn one_realm_cannot_occupy_every_worker() {
    let d = Dirs::new("cap");
    let addr = serve(&d, 3);
    let mut noisy = vec![open(addr, "alice"), open(addr, "alice"), pipelined(addr, "alice", 8)];
    start_slow(&mut noisy);
    let mut fourth = hello(addr);
    let mut bytes = logon("alice");
    bytes.extend(run(SLOW, &[]));
    let t = Instant::now();
    fourth.write_all(&bytes).expect("logon and the slow statement");
    expect(&mut fourth, SUCCESS, "the LOGON a slow statement is pipelined behind");
    // Answered as soon as it is verified: had the statement behind it run
    // there and then, the LOGON's answer would have waited behind it too.
    assert!(
        t.elapsed() < Duration::from_secs(2),
        "the LOGON took {:?}: the statement pipelined behind it ran before its realm's share was weighed",
        t.elapsed()
    );
    noisy.push(fourth);
    std::thread::sleep(Duration::from_millis(300));

    let mut quiet = pipelined(addr, "bob", 4);
    let t = Instant::now();
    assert_eq!(answered(&mut quiet, "RETURN 1"), vec![vec![Value::Int(1)]]);
    assert!(
        t.elapsed() < P99_BOUND,
        "realm 2 waited {:?} beside realm 1's four statements",
        t.elapsed()
    );
    still_running(&mut noisy);
}

/// A realm declared by statement is a tenant the workers are shared with,
/// as one in the file is. The file serves realm 1 alone; the server's
/// administrator declares realm 2's namespace; realm 1 then runs a statement
/// that does not end on as many sessions as there are workers, and realm 2
/// is still answered.
#[test]
fn a_realm_declared_by_statement_divides_the_workers_too() {
    let d = Dirs::new("declared");
    let addr = serve_with(config(&d, false, 3), 3);
    let mut sam = open(addr, "sam");
    assert_eq!(answered(&mut sam, "CREATE NAMESPACE 1 AS OVERLAY FOR REALM 2"), Vec::<Vec<Value>>::new());
    let mut noisy: Vec<Stream> = (0..3).map(|_| open(addr, "alice")).collect();
    start_slow(&mut noisy);

    let mut quiet = open(addr, "bob");
    let (p99, max) = p99_of_return_1(&mut quiet, 20);
    assert!(
        p99 < P99_BOUND,
        "realm 2, declared by statement, took {p99:?} at p99 (max {max:?}) beside realm 1's statements"
    );
    still_running(&mut noisy);
}

/// A tenant's administrator, bound to no graph, counts with its tenant: its
/// session and its tenant's sessions together run on at most `workers − 1`
/// workers. On three workers realm 1 runs a statement that does not end on
/// two; realm 1's administrator's statement waits for one of them to end,
/// and realm 2 is answered on the third worker meanwhile. Counted under the
/// system realm, the administrator's statement ran on the third worker at
/// once — its own share beside its tenant's, where long work of its own
/// would have held the last worker.
#[test]
fn a_tenants_administrator_is_held_to_its_tenants_share_of_the_workers() {
    let d = Dirs::new("tenant-admin");
    let addr = serve(&d, 3);
    let mut noisy = vec![open(addr, "alice"), open(addr, "alice")];
    start_slow(&mut noisy);

    let mut tad = open(addr, "tad");
    tad.write_all(&run("CREATE ROLE helpers FOR REALM 1", &[])).expect("an administrative statement");
    tad.set_read_timeout(Some(Duration::from_millis(500))).expect("timeout");
    assert!(
        read_one(&mut tad).is_none(),
        "realm 1's administrator was answered while realm 1's statements ran on every worker but one: \
         its session was counted under another realm than its tenant's"
    );
    tad.set_read_timeout(Some(PATIENCE)).expect("timeout");
    let mut quiet = open(addr, "bob");
    let (p99, max) = p99_of_return_1(&mut quiet, 20);
    assert!(p99 < P99_BOUND, "realm 2 took {p99:?} at p99 (max {max:?}) beside realm 1's sessions");
    still_running(&mut noisy);

    // One of realm 1's statements ends — its client goes away — and its
    // administrator's turn comes.
    drop(noisy.remove(0));
    assert_eq!(rows(&mut tad, "realm 1's administrator, once a worker of its share was free"), Vec::<Vec<Value>>::new());
    still_running(&mut noisy);
}
