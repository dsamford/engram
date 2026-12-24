#![allow(clippy::disallowed_methods)]
//! While memory is past the reclaim line, the largest statements in flight
//! are named beside the memory line, and every stop names what it stopped by
//! the connection whose it was: a statement by how long it has run, its
//! meter's figure and its builds', its realm, and the statement by its shape
//! and digest, never its text; a result held for its client by the statement
//! that made it; an open transaction by how long it had been open (ledger
//! L-2072).
//!
//! On a loaded server (build 1030) each wave held 10 to 15 GB in three or four
//! statements whose meters read 0 MB. A statement's line was written only
//! when it ended, and a statement a stop took wrote none: the stop's line
//! named the realm, the holder's kind and its figure, and nothing that said
//! which client's statement it was, so the log could not say which shapes
//! held the memory.
//!
//! The first two tests read the lines' formatters over holders built by
//! hand. The rest run a server as production is configured — TLS, a ceiling
//! governed, no development profile — over a store in memory, the process's
//! memory read through the governor's seam as a base the test sets plus what
//! the statements' meters, the results held for their clients and the open
//! transactions hold, and read the server's log through a sink.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_graph::stmt_memory::{HolderKind, HolderLook, NamedHolder, StatementName};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

const MB: u64 = 1024 * 1024;

/// The ceiling the formatters' tests name: A loaded server's.
const CEILING: u64 = 24_576 * MB;

/// The clock the lines are written at.
const NOW: u64 = 1_793_338_000_000;

fn holder(id: u64, kind: HolderKind, held: u64, building: u64, name: Option<(u64, &str, u64)>) -> NamedHolder {
    NamedHolder {
        look: HolderLook {
            id,
            kind,
            realm: 1,
            held,
            building,
            stoppable: true,
            storm_key: 0,
            stopped: false,
        },
        name: name.map(|(conn, text, began_ms)| {
            Arc::new(StatementName {
                conn,
                text: Arc::from(text),
                began_ms,
                digest: [0; 8],
            })
        }),
    }
}

/// A statement run on `conn` for `ran_ms`, holding `held` and building
/// `building` bytes.
fn statement(id: u64, conn: u64, held: u64, building: u64, text: &str, ran_ms: u64) -> NamedHolder {
    holder(id, HolderKind::Statement, held, building, Some((conn, text, NOW - ran_ms)))
}

/// A wave's statements: three of a shape a loaded server's waves held, at 0 MB by
/// their meters, and one holding more, with literals no line may carry.
fn wave() -> Vec<NamedHolder> {
    vec![
        statement(
            11,
            131,
            0,
            0,
            "MATCH (n:Alder {userId: 'u-secret-1', nodeType: 'inbox-77'}) WHERE n.acornFrost IS NOT NULL \
             RETURN n",
            41_500,
        ),
        statement(12, 128, 0, 0, "MATCH (w:Anvil {cedarKnot: 'pending'}) RETURN w.id", 12_000),
        statement(13, 129, 512 * MB, 64 * MB, "MATCH (a:Basin) WHERE a.title = 'hunter2' RETURN a", 2_500),
        statement(14, 130, 0, 0, "RETURN 1", 100),
        statement(15, 132, 0, 0, "RETURN 2", 50),
        statement(16, 133, 0, 0, "RETURN 3", 10),
        // A result held for its client, by the statement that made it, and
        // an open transaction, by its connection alone: neither is a
        // statement in flight.
        holder(
            20,
            HolderKind::Result,
            900 * MB,
            0,
            Some((134, "MATCH (d:Doc {owner: 'u-secret-2'}) RETURN d.body", NOW - 7_000)),
        ),
        holder(22, HolderKind::Transaction, 700 * MB, 0, Some((135, "", NOW - 95_000))),
        // A statement no adapter named: no line can name it.
        holder(21, HolderKind::Statement, 800 * MB, 0, None),
    ]
}

/// A STATEMENT IN FLIGHT PAST THE RECLAIM LINE IS NAMED ON THE NEXT MEMORY
/// LINE. Past the low-water mark, a line beside the memory line names each
/// of the five largest statements in flight, largest first and the longest
/// running first among equals: its connection, how long it has run, what its
/// meter and its builds hold, its realm, and the statement by its shape, cut
/// to 120 characters, with its digest — no literal of it. Under the line, no
/// statement is named, and neither a held result nor an open transaction is
/// a statement in flight.
#[test]
fn a_statement_in_flight_past_the_reclaim_line_is_named_on_the_next_memory_line() {
    let holders = wave();
    let past = engram_server::statements_in_flight_lines(&holders, CEILING * 85 / 100, CEILING, NOW);
    let lines: Vec<&str> = past.iter().map(|l| l.as_str()).collect();
    assert_eq!(lines.len(), 5, "the five largest statements in flight, named: {lines:#?}");
    assert!(
        lines[0].starts_with(&format!("[engram-server] t={NOW} memory past the reclaim line: statement 1 of 7 in flight"))
            && lines[0].contains("on conn 129, running 2 s, holding 512 MB (building 64 MB) in realm 1: MATCH (a:Basin)"),
        "the largest statement is not named first, by its connection, run time and figures: {lines:#?}"
    );
    assert!(
        lines[1].contains("statement 2 of 7 in flight on conn 131, running 41 s, holding 0 MB in realm 1: MATCH (n:Alder"),
        "a statement at 0 MB by its meter, running longest, is not named next: {lines:#?}"
    );
    assert!(lines[2].contains("on conn 128, running 12 s, holding 0 MB in realm 1: MATCH (w:Anvil"), "{lines:#?}");
    for line in &lines {
        assert!(line.contains(" (digest "), "a statement named without its digest: {line}");
        for literal in ["u-secret-1", "hunter2", "pending", "inbox-77"] {
            assert!(!line.contains(literal), "a line carries a statement's literal {literal:?}: {line}");
        }
        assert!(!line.contains("conn 134") && !line.contains("conn 135"), "a result or a transaction was named in flight: {line}");
    }
    let at = lines[3].find("in realm 1: ").expect("the statement's shape") + "in realm 1: ".len();
    assert_eq!(&lines[3][at..at + 8], "RETURN ?", "a statement's literal is a placeholder: {}", lines[3]);
    assert!(
        engram_server::statements_in_flight_lines(&holders, CEILING * 79 / 100, CEILING, NOW).is_empty(),
        "statements are named under the reclaim line"
    );
}

/// EACH RECLAIM STEP NAMES THE LARGEST STATEMENTS IN FLIGHT BESIDE ITS LINE
/// (ledger L-2056's build 1031 reading). The names were written only beside
/// a memory line whose own sample was past the reclaim line, and waves that
/// crossed it between two samples left the statements holding the memory
/// unnamed all day. A step is taken only past the line, and names beside its
/// own line the three largest statements in flight, by the step's number,
/// each as the memory line names one; and the reclaim's refusal of a
/// statement at its line names it the same way.
#[test]
fn each_reclaim_step_names_the_largest_statements_in_flight_beside_its_line() {
    let holders = wave();
    let lines: Vec<String> = engram_server::statements_at_step_lines(&holders, 42, NOW)
        .iter()
        .map(|l| l.as_str().to_string())
        .collect();
    assert_eq!(lines.len(), 3, "the three largest statements in flight, named: {lines:#?}");
    assert!(
        lines[0].starts_with(&format!("[engram-server] t={NOW} memory reclaim step #42: statement 1 of 7 in flight"))
            && lines[0].contains("on conn 129, running 2 s, holding 512 MB (building 64 MB) in realm 1: MATCH (a:Basin)"),
        "the largest statement is not named first beside the step: {lines:#?}"
    );
    for line in &lines {
        assert!(line.contains(" (digest "), "a statement named without its digest: {line}");
        for literal in ["u-secret-1", "hunter2", "pending", "inbox-77"] {
            assert!(!line.contains(literal), "a line carries a statement's literal {literal:?}: {line}");
        }
    }
    let refused = engram_server::refused_statement_line(&holders[2], 512 * MB, NOW).expect("a refused statement is named");
    assert!(
        refused.as_str().starts_with(&format!(
            "[engram-server] t={NOW} memory: refused at the reclaim line, past its share of the statement pool, the statement on conn 129, running 2 s, holding 512 MB"
        )),
        "{}",
        refused.as_str()
    );
    // A wake whose refusals at the line covered what was past the target
    // takes no step, and names the statements still in flight the same way,
    // headed by the line in place of a step's number (the re-review of
    // L-2056's N1).
    let at_the_line: Vec<String> = engram_server::statements_at_reclaim_line_lines(&holders, NOW)
        .iter()
        .map(|l| l.as_str().to_string())
        .collect();
    assert_eq!(at_the_line.len(), 3, "the three largest statements in flight, named at the line: {at_the_line:#?}");
    assert!(
        at_the_line[0].starts_with(&format!("[engram-server] t={NOW} memory reclaim line: statement 1 of 7 in flight"))
            && at_the_line[0].contains("on conn 129, running 2 s, holding 512 MB (building 64 MB) in realm 1: MATCH (a:Basin)"),
        "the largest statement is not named first at the reclaim line: {at_the_line:#?}"
    );
    for line in &at_the_line {
        for literal in ["u-secret-1", "hunter2", "pending", "inbox-77"] {
            assert!(!line.contains(literal), "a line carries a statement's literal {literal:?}: {line}");
        }
    }
}

/// WHAT A STOP TOOK IS NAMED ON ITS LINE BY ITS CONNECTION. A stopped
/// statement by how long it had run, what it held when it was stopped, its
/// realm, its shape and its digest, no literal of it; a dropped result by
/// how long ago the statement that made it began, what it held and that
/// statement, named the same way; a rolled-back transaction by how long it
/// had been open and what it held, and no statement. A holder no adapter
/// named is named by no line.
#[test]
fn what_a_stop_took_is_named_on_its_line_by_its_connection() {
    let holders = wave();
    let line = engram_server::stopped_statement_line(&holders[0], 3 * MB, NOW).expect("a stopped statement is named");
    let line = line.as_str();
    assert!(
        line.starts_with(&format!(
            "[engram-server] t={NOW} memory: stopped the statement on conn 131, running 41 s, holding 3 MB in realm 1: \
             MATCH (n:Alder"
        )),
        "the stop line does not name the statement it stopped: {line}"
    );
    assert!(line.contains(" (digest ") && !line.contains("u-secret-1") && !line.contains("inbox-77"), "{line}");
    let result = engram_server::stopped_statement_line(&holders[6], 900 * MB, NOW).expect("a dropped result is named");
    let result = result.as_str();
    assert!(
        result.starts_with(&format!(
            "[engram-server] t={NOW} memory: dropped the result held for conn 134, made 7 s ago, holding 900 MB in \
             realm 1: MATCH (d:Doc"
        )),
        "the stop line does not name the result it dropped by its connection and its statement: {result}"
    );
    assert!(result.contains(" (digest ") && !result.contains("u-secret-2"), "{result}");
    let txn = engram_server::stopped_statement_line(&holders[7], 700 * MB, NOW).expect("a rolled-back transaction is named");
    assert_eq!(
        txn.as_str(),
        format!("[engram-server] t={NOW} memory: rolled back the transaction open on conn 135, open 95 s, holding 700 MB in realm 1"),
        "the stop line does not name the transaction it rolled back by its connection"
    );
    assert!(engram_server::stopped_statement_line(&holders[8], 800 * MB, NOW).is_none(), "an unnamed holder was named");
}

// ---------------------------------------------------------------------------
// Through a server.

/// The server's ceiling: 1 GiB. Its high-water mark is 921.6 MiB.
const CEILING_MB: u64 = 1024;

/// The process's memory, as the governor's reader sums it: a base the test
/// sets, and what statements, held results and open transactions hold.
static BASE: AtomicU64 = AtomicU64::new(0);

static SERIAL: Mutex<()> = Mutex::new(());

fn read() -> Option<usize> {
    let held = BASE.load(Relaxed)
        + engram_graph::stmt_memory::statement_bytes()
        + engram_graph::stmt_memory::result_bytes()
        + engram_graph::stmt_memory::transaction_bytes();
    usize::try_from(held).ok()
}

/// `permille` thousandths of the ceiling, in bytes.
fn of_ceiling(permille: u64) -> u64 {
    CEILING_MB * MB * permille / 1000
}

/// The governor, started once for the process through the boot's own seam,
/// and the Bolt sessions' wall clock registered as the server's `main`
/// registers it: what a name's start is read by, and so how long a line says
/// its statement has run.
fn governed(cfg: &mut ServerConfig) {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        engram_bolt::set_wall_clock_probe(Box::new(engram_server::unix_ms));
        let mut first = ServerConfig::default();
        engram_server::govern_memory_reading(&mut first, Some(CEILING_MB * MB), read);
        assert!(!first.memory_ceiling_unenforced && !first.memory_ceiling_off, "the ceiling is governed");
    });
    cfg.memory_ceiling_off = false;
    cfg.memory_ceiling_unenforced = false;
}

/// The process's memory read back at nothing, and the governor admitting
/// again before the test goes on.
fn calm() {
    use engram_graph::interp::{MEMORY_CEILING_REACHED, MEMORY_NARROWED, MEMORY_RSS_MB};
    BASE.store(0, Relaxed);
    let began = std::time::Instant::now();
    while (MEMORY_RSS_MB.load(Relaxed) >= CEILING_MB * 8 / 10
        || MEMORY_CEILING_REACHED.load(Relaxed)
        || MEMORY_NARROWED.load(Relaxed))
        && began.elapsed() < Duration::from_secs(10)
    {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A server governed as production is, with no share of the statement pool
/// refusing a statement first: its host, the address it serves, its
/// listener's handle, and the share floor to put back.
fn serve() -> (Host, SocketAddr, engram_server::host::ServerHandle, u64) {
    let floor = engram_graph::stmt_memory::STATEMENT_SHARE_FLOOR.swap(1 << 40, Relaxed);
    let mut cfg = ServerConfig {
        security: Some(Arc::new(
            SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses"),
        )),
        workers: 2,
        ..ServerConfig::default()
    };
    governed(&mut cfg);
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
    (host, addr, handle, floor)
}

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = Vec::new();
    for chunk in payload.chunks(0xFFFF) {
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

/// A RUN of `text` with `params`.
fn run_msg(text: &str, params: &[(&str, Value)]) -> Vec<u8> {
    msg(0x10, vec![Pack::Value(Value::Str(text.into())), map(params), map(&[])])
}

/// A PULL of every row.
fn pull_msg() -> Vec<u8> {
    msg(0x3F, vec![map(&[("n", Value::Int(-1))])])
}

/// The next message on `sock`: its tag and its first field as a map.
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
                _ => BTreeMap::new(),
            };
            return (tag, m);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("a chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// The next message on `sock` that is not a record.
fn summary(sock: &mut impl Read) -> (u8, BTreeMap<String, Value>) {
    loop {
        match read_one(sock) {
            (0x71, _) => {}
            other => return other,
        }
    }
}

/// A session over the harness's TLS, through the handshake, HELLO and a
/// LOGON naming no credential: one that sends a RUN and pulls nothing, or
/// opens a transaction and idles, which [`engram_bolt`]'s client never does.
fn log_on(addr: SocketAddr) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(60))).expect("timeout");
    sock.write_all(&[
        0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ])
    .expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_one(&mut sock).0, 0x70, "HELLO");
    sock.write_all(&msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])])).expect("logon");
    assert_eq!(read_one(&mut sock).0, 0x70, "LOGON");
    sock
}

/// The server's log lines, as a sink takes them.
#[derive(Default)]
struct Lines(Mutex<Vec<String>>);

impl engram_observe::log::LogSink for Lines {
    fn log(&self, _level: engram_observe::log::Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

impl Lines {
    /// Installed as the process's sink until the guard is dropped.
    fn install() -> (Arc<Lines>, SinkGuard) {
        let lines = Arc::new(Lines::default());
        let was = engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn engram_observe::log::LogSink>));
        (lines, SinkGuard(Some(was)))
    }

    fn taken(&self) -> Vec<String> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// Puts the sink the test replaced back, however the test ends.
struct SinkGuard(Option<Option<Arc<dyn engram_observe::log::LogSink>>>);

impl Drop for SinkGuard {
    fn drop(&mut self) {
        if let Some(was) = self.0.take() {
            engram_observe::log::set_sink(was);
        }
    }
}

/// The holder of `kind` its adapter named, with `text` for a statement's or
/// a result's: its id and the connection it is named by. Every holder of
/// that kind and text is listed in the panic when none or more than one is.
fn named(kind: HolderKind, text: &str) -> (u64, u64) {
    let found: Vec<NamedHolder> = engram_graph::stmt_memory::named_holders()
        .into_iter()
        .filter(|h| h.look.kind == kind)
        .collect();
    let mine: Vec<&NamedHolder> = found
        .iter()
        .filter(|h| h.name.as_ref().is_some_and(|n| &*n.text == text))
        .collect();
    match mine.as_slice() {
        [h] => (h.look.id, h.name.as_ref().expect("named").conn),
        _ => panic!(
            "no single {kind:?} named by its connection and the text {text:?}: {:?}",
            found.iter().map(|h| (h.look.id, h.name.as_deref().map(|n| (n.conn, n.text.to_string())))).collect::<Vec<_>>()
        ),
    }
}

/// Wait up to ten seconds for `done`.
fn within_ten_seconds(done: impl Fn() -> bool) -> bool {
    let began = std::time::Instant::now();
    while !done() {
        if began.elapsed() > Duration::from_secs(10) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

/// The read a held result's tests leave unpulled: about 200 MB by the
/// estimate a held result is counted at, a literal no line may carry in it.
fn big_read() -> String {
    format!("UNWIND range(1, 50000) AS i RETURN i, 'secret-{}' AS s", "x".repeat(4000))
}

/// An idle transaction's write: thirty thousand nodes of a 4,000-character
/// string, about 120 MB buffered.
const TXN_WRITE: &str = "UNWIND range(1, 30000) AS i CREATE (:T {i: i, s: $s})";

/// Open a transaction on `s`, write [`TXN_WRITE`] into it, and leave it idle.
fn idle_transaction(s: &mut Stream) {
    s.write_all(&msg(0x11, vec![map(&[])])).expect("begin");
    assert_eq!(read_one(s).0, 0x70, "the fixture: BEGIN");
    let mut bytes = run_msg(TXN_WRITE, &[("s", Value::Str("x".repeat(4000)))]);
    bytes.extend(pull_msg());
    s.write_all(&bytes).expect("run+pull");
    assert_eq!(read_one(s).0, 0x70, "the fixture: the transaction's RUN");
    assert_eq!(summary(s).0, 0x70, "the fixture: the transaction's PULL");
}

/// Past the process's twentieth stop for memory, and ten short of a
/// hundredth: the stop's own line is written for the first twenty and every
/// hundredth after, and no stop here is one of those.
fn past_the_twentieth_stop() {
    let n = engram_graph::stmt_memory::MEMORY_STOPS.load(Relaxed);
    engram_graph::stmt_memory::MEMORY_STOPS.store(n.max(1_000) / 100 * 100 + 121, Relaxed);
}

/// The lines naming what was stopped on `conn`, beginning `what`.
fn naming<'a>(lines: &'a [String], what: &str, conn: u64) -> Vec<&'a String> {
    let head = format!("{what}{conn},");
    lines.iter().filter(|l| l.starts_with("[engram-server] t=") && l.contains(&head)).collect()
}

/// EVERY STOP PAST THE PROCESS'S TWENTIETH NAMES WHAT IT TOOK BY ITS
/// CONNECTION. The stop's own line is written for the process's first twenty
/// stops and every hundredth after, and the line naming the statement it
/// took was written only with it: A loaded server, which rides wave after wave,
/// passes twenty stops in its first. A result held for its client, an
/// explicit transaction and a statement were named by nothing at all: the
/// Bolt session named its statements alone. Here, past the twentieth stop,
/// one at a time: a held read result is dropped at 97.5% of the ceiling, a
/// statement collecting maps past the high-water mark with nothing left to
/// give back is stopped, and an idle transaction holding most is rolled back
/// at 97.5%. Each is named by the connection whose it was, and the result and
/// the statement by their shape and digest, no literal of either.
#[test]
fn every_stop_past_the_processs_twentieth_names_what_it_took_by_its_connection() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (lines, sink) = Lines::install();
    let (host, addr, handle, floor) = serve();
    calm();
    past_the_twentieth_stop();
    use engram_graph::stmt_memory::{MEMORY_STOPS, RESULTS_DROPPED, TXNS_FAILED_FOR_MEMORY};

    // A RESULT held for its client, dropped at 97.5%.
    let mut a = log_on(addr);
    a.write_all(&run_msg(&big_read(), &[])).expect("run");
    assert_eq!(read_one(&mut a).0, 0x70, "the fixture: the read's RUN was answered and its result held");
    let (_, result_conn) = named(HolderKind::Result, &big_read());
    let dropped = RESULTS_DROPPED.load(Relaxed);
    BASE.store(of_ceiling(975).saturating_sub(engram_graph::stmt_memory::result_bytes()), Relaxed);
    let result_dropped = within_ten_seconds(|| RESULTS_DROPPED.load(Relaxed) > dropped);
    calm();

    // A STATEMENT collecting maps past the high-water mark, stopped. Its
    // session is named first by a result it leaves for a moment.
    let mut c = log_on(addr);
    c.write_all(&run_msg("RETURN 1 AS x", &[])).expect("run");
    assert_eq!(read_one(&mut c).0, 0x70, "the fixture: a small read");
    let (_, statement_conn) = named(HolderKind::Result, "RETURN 1 AS x");
    c.write_all(&pull_msg()).expect("pull");
    assert_eq!(summary(&mut c).0, 0x70, "the fixture: the small read pulled");
    // Idle at 85% long enough for the reclaim to find nothing to give back.
    BASE.store(of_ceiling(850), Relaxed);
    std::thread::sleep(Duration::from_millis(1500));
    let stops = MEMORY_STOPS.load(Relaxed);
    let grow = "UNWIND range(1, 3000) AS a UNWIND range(1, 1000) AS b WITH collect({i: a * 1000 + b}) AS l RETURN size(l)";
    let mut bytes = run_msg(grow, &[]);
    bytes.extend(pull_msg());
    c.write_all(&bytes).expect("run+pull");
    let grown = summary(&mut c);
    let statement_stopped = MEMORY_STOPS.load(Relaxed) > stops;
    calm();

    // An idle TRANSACTION holding most, rolled back at 97.5%.
    let mut b = log_on(addr);
    idle_transaction(&mut b);
    let (_, txn_conn) = named(HolderKind::Transaction, "");
    let failed = TXNS_FAILED_FOR_MEMORY.load(Relaxed);
    BASE.store(of_ceiling(975).saturating_sub(engram_graph::stmt_memory::transaction_bytes()), Relaxed);
    let rolled_back = within_ten_seconds(|| TXNS_FAILED_FOR_MEMORY.load(Relaxed) > failed);
    calm();

    engram_graph::stmt_memory::STATEMENT_SHARE_FLOOR.store(floor, Relaxed);
    drop((a, b, c));
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
    drop(sink);
    let said = lines.taken();
    let all = said.join("\n");
    assert!(result_dropped, "the fixture: the held result was not dropped at 97.5% within ten seconds:\n{all}");
    assert_eq!(grown.0, 0x7F, "the fixture: the statement past the high-water mark was answered: {grown:?}");
    assert!(statement_stopped, "the fixture: the statement was not stopped for memory:\n{all}");
    assert!(rolled_back, "the fixture: the idle transaction was not rolled back at 97.5% within ten seconds:\n{all}");
    assert!(
        said.iter().all(|l| !l.contains(": stopped a ") && !l.contains(": stopped an ")),
        "a stop's own line was written past the twentieth stop, short of a hundredth:\n{all}"
    );

    let result = naming(&said, "memory: dropped the result held for conn ", result_conn);
    assert_eq!(result.len(), 1, "the dropped result is not named by its connection, {result_conn}:\n{all}");
    assert!(
        result[0].contains(", made ")
            && result[0].contains("in realm 1: UNWIND range(?, ?) AS i RETURN i, ? AS s (digest ")
            && !result[0].contains("secret-"),
        "the dropped result is not named by its statement's shape and digest alone: {}",
        result[0]
    );
    let stopped = naming(&said, "memory: stopped the statement on conn ", statement_conn);
    assert_eq!(stopped.len(), 1, "the stopped statement is not named by its connection, {statement_conn}:\n{all}");
    assert!(
        stopped[0].contains(", running ") && stopped[0].contains("UNWIND range(?, ?) AS a") && stopped[0].contains(" (digest "),
        "the stopped statement is not named by its shape and digest: {}",
        stopped[0]
    );
    let txn = naming(&said, "memory: rolled back the transaction open on conn ", txn_conn);
    assert_eq!(txn.len(), 1, "the rolled-back transaction is not named by its connection, {txn_conn}:\n{all}");
    assert!(
        txn[0].contains(", open ") && txn[0].ends_with(" in realm 1"),
        "the rolled-back transaction is not named by how long it was open, alone: {}",
        txn[0]
    );
}

/// A STOP OF EVERY HOLDER NAMES EACH IT TOOK BY ITS CONNECTION. Past 98% of
/// the ceiling and rising, the server stops every statement running, drops
/// every result held for its client and rolls back every idle transaction
/// holding anything, at once: its line named the count and the bytes, and
/// only a statement it took was named, where a held result and an open
/// transaction were named by nothing. Here a held read result and an idle
/// transaction are both taken by one jump past 98%, and each is named by its
/// connection.
#[test]
fn a_stop_of_every_holder_names_each_it_took_by_its_connection() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (lines, sink) = Lines::install();
    let (host, addr, handle, floor) = serve();
    calm();
    use engram_graph::stmt_memory::{RESULTS_DROPPED, TXNS_FAILED_FOR_MEMORY};

    let mut a = log_on(addr);
    a.write_all(&run_msg(&big_read(), &[])).expect("run");
    assert_eq!(read_one(&mut a).0, 0x70, "the fixture: the read's RUN was answered and its result held");
    let (_, result_conn) = named(HolderKind::Result, &big_read());
    let mut b = log_on(addr);
    idle_transaction(&mut b);
    let (_, txn_conn) = named(HolderKind::Transaction, "");
    let (dropped, failed) = (RESULTS_DROPPED.load(Relaxed), TXNS_FAILED_FOR_MEMORY.load(Relaxed));
    let held = engram_graph::stmt_memory::result_bytes() + engram_graph::stmt_memory::transaction_bytes();
    // One jump to 99%: rising, and past 98% at the first wake that sees it.
    BASE.store(of_ceiling(990).saturating_sub(held), Relaxed);
    let both = within_ten_seconds(|| {
        RESULTS_DROPPED.load(Relaxed) > dropped && TXNS_FAILED_FOR_MEMORY.load(Relaxed) > failed
    });
    calm();

    engram_graph::stmt_memory::STATEMENT_SHARE_FLOOR.store(floor, Relaxed);
    drop((a, b));
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
    drop(sink);
    let said = lines.taken();
    let all = said.join("\n");
    assert!(both, "the fixture: the result and the transaction were not both taken past 98%:\n{all}");
    assert!(
        said.iter().any(|l| l.contains("past 98% and rising: stopped every statement")),
        "the fixture: the stop of every holder was not the one that took them:\n{all}"
    );
    let result = naming(&said, "memory: dropped the result held for conn ", result_conn);
    assert_eq!(result.len(), 1, "the stop of every holder named no result on {result_conn}:\n{all}");
    assert!(
        result[0].contains("UNWIND range(?, ?) AS i RETURN i, ? AS s (digest ") && !result[0].contains("secret-"),
        "{}",
        result[0]
    );
    let txn = naming(&said, "memory: rolled back the transaction open on conn ", txn_conn);
    assert_eq!(txn.len(), 1, "the stop of every holder named no transaction on {txn_conn}:\n{all}");
}

/// A STATEMENT RUN OVER BOLT IS NAMED BY ITS CONNECTION AND ITS SHAPE WHILE
/// IT RUNS. The Bolt session names each statement it runs on its meter — its
/// connection, its text and when it began — and the line the stats thread
/// writes beside each memory line past the reclaim line names it from there:
/// a statement in flight is named on the next memory line. Its session is
/// named first by a result it leaves for a moment, so the line is read for
/// that session's connection. Under the reclaim line no statement is named.
#[test]
fn a_statement_run_over_bolt_is_named_by_its_connection_and_its_shape_while_it_runs() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (host, addr, handle, floor) = serve();
    calm();
    let mut c = log_on(addr);
    c.write_all(&run_msg("RETURN 1 AS x", &[])).expect("run");
    assert_eq!(read_one(&mut c).0, 0x70, "the fixture: a small read");
    let (_, conn) = named(HolderKind::Result, "RETURN 1 AS x");
    c.write_all(&pull_msg()).expect("pull");
    assert_eq!(summary(&mut c).0, 0x70, "the fixture: the small read pulled");
    // A hundred million rows, none kept: it runs until it is stopped.
    let long = "UNWIND range(1, 10000) AS a UNWIND range(1, 10000) AS b WITH a, b WHERE a + b < 0 RETURN count(*) AS n";
    let mut bytes = run_msg(long, &[]);
    bytes.extend(pull_msg());
    c.write_all(&bytes).expect("run+pull");
    let running = within_ten_seconds(|| {
        engram_graph::stmt_memory::named_holders().iter().any(|h| {
            h.look.kind == HolderKind::Statement && h.name.as_ref().is_some_and(|n| n.conn == conn && &*n.text == long)
        })
    });
    let (lines, sink) = Lines::install();
    let written = engram_server::name_statements_in_flight(of_ceiling(850), CEILING_MB * MB);
    let under = engram_server::name_statements_in_flight(of_ceiling(790), CEILING_MB * MB);
    drop(sink);
    // Stopped where it stands, as the reclaim would.
    let id = engram_graph::stmt_memory::named_holders()
        .into_iter()
        .find(|h| h.look.kind == HolderKind::Statement && h.name.as_ref().is_some_and(|n| n.conn == conn))
        .map(|h| h.look.id);
    let stopped = id.and_then(engram_graph::stmt_memory::stop);
    let answered = summary(&mut c);
    engram_graph::stmt_memory::STATEMENT_SHARE_FLOOR.store(floor, Relaxed);
    drop(c);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
    let said = lines.taken();
    assert!(running, "a statement running over Bolt was not named on its meter by its connection, {conn}, and its text");
    assert!(written >= 1, "no statement in flight was named past the reclaim line: {said:#?}");
    let head = format!(" in flight on conn {conn}, running ");
    let line = said.iter().find(|l| l.contains(&head)).unwrap_or_else(|| {
        panic!("the statement in flight is not named by its session's connection, {conn}: {said:#?}")
    });
    assert!(
        line.starts_with("[engram-server] t=")
            && line.contains("memory past the reclaim line: statement ")
            && line.contains("UNWIND range(?, ?) AS a UNWIND range(?, ?) AS b")
            && line.contains(" (digest "),
        "the statement in flight is not named by its shape and digest: {line}"
    );
    assert_eq!(under, 0, "a statement was named under the reclaim line");
    assert!(stopped.is_some(), "the fixture: the statement was not stopped");
    assert_eq!(answered.0, 0x7F, "the fixture: the stopped statement was answered: {answered:?}");
}
