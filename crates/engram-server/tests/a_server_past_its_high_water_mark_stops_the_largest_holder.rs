#![allow(clippy::disallowed_methods)]
//! A server past its memory ceiling's high-water mark, with nothing it holds
//! for speed left to give back, stops the largest holder and stays under its
//! ceiling (ledger L-2056).
//!
//! On a loaded server (rc.327) nothing the engine held was left to let go of, and
//! the statements already running went on growing: memory rose from 22,177
//! MiB, where new statements were refused, past the pod's 24,576 MiB limit
//! in 14 s, and the kernel killed the process — every statement with it.
//! The owner's direction of 2026-10-26: memory pressure must degrade service
//! and never stop the process.
//!
//! Here the process's memory is read through the governor's seam as a base
//! the test sets plus what the statements' meters, the results held for
//! their clients and the open transactions hold, so a statement that
//! materialises moves it as it would the process's. The store is in memory: the server holds nothing for
//! speed that the reclaim could give back. The server is configured as
//! production is: TLS, a ceiling governed, no development profile.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

const MIB: u64 = 1024 * 1024;
/// The ceiling: 1 GiB. Its high-water mark is 921.6 MiB.
const CEILING_MB: u64 = 1024;

/// The process's memory, as the governor's reader sums it: a base the test
/// sets, and what statements and held results hold by their meters.
static BASE: AtomicU64 = AtomicU64::new(0);
/// The most the reader has read since the test began.
static MOST: AtomicU64 = AtomicU64::new(0);

static SERIAL: Mutex<()> = Mutex::new(());

fn read() -> Option<usize> {
    let held = BASE.load(Relaxed)
        + engram_graph::stmt_memory::statement_bytes()
        + engram_graph::stmt_memory::result_bytes()
        + engram_graph::stmt_memory::transaction_bytes();
    MOST.fetch_max(held, Relaxed);
    usize::try_from(held).ok()
}

/// The governor, started once for the process through the boot's own seam.
fn governed(cfg: &mut ServerConfig) {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let mut first = ServerConfig::default();
        engram_server::govern_memory_reading(&mut first, Some(CEILING_MB * MIB), read);
        assert!(!first.memory_ceiling_unenforced && !first.memory_ceiling_off, "the ceiling is governed");
    });
    cfg.memory_ceiling_off = false;
    cfg.memory_ceiling_unenforced = false;
}

/// The process's memory read back at nothing, and the governor admitting
/// again: the governor is the process's, and a test before this one that
/// left it refusing — memory at the ceiling as it ended, sampled every
/// 100 ms — would refuse this one's statements from the start, as if this
/// one's memory had put it there.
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

/// A server governed as production is: TLS, no development profile, a
/// ceiling governed through the test's reader, and no share of the statement
/// pool refusing a statement first — a stop's test, not the share's
/// (`a_statement_past_its_memory_bound_is_refused_by_name`). Its host, the
/// address it serves, its listener's handle, and the share floor to put back.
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

/// A session over the harness's TLS, through the handshake, HELLO and a
/// LOGON naming no credential, as a driver's to a server that authenticates
/// nobody: one that sends a RUN and pulls nothing, which [`engram_bolt`]'s
/// client never does.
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

/// A HELD READ RESULT LARGER THAN ANY STATEMENT IS DROPPED FIRST. One
/// session runs a read and pulls nothing: its result, about 200 MB, is held
/// for it. The server sits past its low-water mark with nothing it holds for
/// speed to give back, and a statement of another session collects maps
/// into a list until memory passes the high-water mark, holding more than the
/// least a stop takes (64 MiB) and less than the result — and, the whole of
/// its list, less than would take memory past the mark again once the
/// result has gone. The reclaim takes the largest holder of the realm
/// holding most: the result, not the statement. The result goes, and the
/// memory it was counted at with it; its next `PULL` is answered with the
/// named, retryable error, the statement running beside it is answered, and
/// the process never reaches its ceiling.
#[test]
fn a_held_read_result_larger_than_any_statement_is_dropped_first() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (host, addr, handle, floor) = serve();
    calm();
    let mut holder = log_on(addr);
    // Rows of a 4,000-character string each: the result is about 200 MB by
    // the estimate a held result is counted at.
    let row = "x".repeat(4000);
    let read = format!("UNWIND range(1, 50000) AS i RETURN i, '{row}' AS s");
    holder
        .write_all(&msg(0x10, vec![Pack::Value(Value::Str(read)), map(&[]), map(&[])]))
        .expect("run");
    let opened = read_one(&mut holder);
    let held = engram_graph::stmt_memory::result_bytes();
    // The process at 81% of its ceiling with the result held: past the
    // low-water mark, so the reclaim has found nothing to give back before
    // the statement starts, and short enough of the high-water mark (90%)
    // that the statement passes it holding more than the least a stop takes.
    BASE.store((CEILING_MB * MIB * 81 / 100).saturating_sub(held), Relaxed);
    std::thread::sleep(Duration::from_millis(1500));
    let stops = engram_graph::stmt_memory::MEMORY_STOPS.load(Relaxed);
    let dropped = engram_graph::stmt_memory::RESULTS_DROPPED.load(Relaxed);
    MOST.store(0, Relaxed);
    // 2^19 maps, sized from what the statement is charged: the UNWIND's list
    // held while it iterates, 72 bytes an item (36 MiB); each map kept, 169
    // bytes (84.5 MiB); and the old buffers its list lets go of as it
    // doubles, 72 bytes an item of each capacity from 4,096 to 2^18, held a
    // whole hold of the governor's readings or two (ledger L-2622): 35.7 MiB
    // at the most. At most 156.2 MiB: past the 92.2 MiB below the mark while
    // the result is held, and under the room below the mark once it has gone
    // — 92.2 MiB and the result, 220 MiB at the least for the result the
    // fixture allows. At 1,200,000, the list's doubling past 2^20 alone put
    // an old buffer of 72 MiB on it, past that room.
    let mut c = engram_test_tls::connect(addr).expect("connect");
    let grown = c.query("UNWIND range(1, 524288) AS i WITH collect({i: i}) AS l RETURN size(l)");
    let most = MOST.load(Relaxed);
    let stopped = engram_graph::stmt_memory::MEMORY_STOPS.load(Relaxed) - stops;
    let results_dropped = engram_graph::stmt_memory::RESULTS_DROPPED.load(Relaxed) - dropped;
    holder
        .write_all(&msg(0x3F, vec![map(&[("n", Value::Int(-1))])]))
        .expect("pull");
    let pulled = loop {
        match read_one(&mut holder) {
            (0x71, _) => {}
            other => break other,
        }
    };
    BASE.store(0, Relaxed);
    engram_graph::stmt_memory::STATEMENT_SHARE_FLOOR.store(floor, Relaxed);
    drop((c, holder));
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
    assert_eq!(opened.0, 0x70, "the fixture: the read's RUN was answered and its result held: {opened:?}");
    assert!(
        held > 128 * MIB && held < 300 * MIB,
        "the fixture: the held result is {} MiB, not about 200 MB",
        held / MIB
    );
    assert!(
        most >= CEILING_MB * MIB * 9 / 10,
        "the fixture: the statement never took the process past its high-water mark ({} MiB at most)",
        most / MIB
    );
    assert_eq!(
        (stopped, results_dropped),
        (1, 1),
        "the reclaim did not stop the held result, the largest holder, and it alone"
    );
    assert!(grown.is_ok(), "the statement beside the larger result was stopped or refused: {grown:?}");
    let (code, message) = (pulled.1.get("code").cloned(), pulled.1.get("message").cloned());
    assert_eq!(pulled.0, 0x7F, "the PULL of a result dropped for memory was answered: {pulled:?}");
    assert_eq!(code, Some(Value::Str("Neo.TransientError.General.MemoryPoolOutOfMemoryError".into())), "{message:?}");
    assert!(
        matches!(&message, Some(Value::Str(m)) if m.contains("stopped to relieve the server's memory")),
        "the PULL's answer does not say why: {message:?}"
    );
    assert!(
        most < CEILING_MB * MIB,
        "the process reached {} MiB of its {CEILING_MB} MiB ceiling before the stop",
        most / MIB
    );
}

/// WITH NOTHING LEFT TO LET GO OF, THE LARGEST STATEMENT IS STOPPED AND THE
/// SERVER STAYS UNDER ITS CEILING. The server idles at 85% of its ceiling; a
/// statement collects millions of maps into one list, which its meter
/// counts as it grows. Past the high-water mark there is no cache, no index
/// and no table to give back, and memory is not falling: the reclaim stops
/// the statement holding most, which is answered with a named, retryable
/// error saying what it held; the process never reaches its ceiling, and the
/// next statement is answered.
#[test]
fn with_nothing_left_to_let_go_of_the_largest_statement_is_stopped_and_the_server_stays_under_its_ceiling() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (host, addr, handle, floor) = serve();
    calm();
    // Idle at 85% long enough for the reclaim to find nothing to give back.
    BASE.store(CEILING_MB * MIB * 85 / 100, Relaxed);
    std::thread::sleep(Duration::from_millis(1500));
    let mut c = engram_test_tls::connect(addr).expect("connect");
    let stops = engram_graph::stmt_memory::MEMORY_STOPS.load(Relaxed);
    MOST.store(0, Relaxed);
    // Three million maps from two short ranges: a `range()` of three million
    // values is a list of over 200 MB built in one evaluation, which its
    // meter counts at once (ledger L-2056's review), and no stop can come
    // between a list's charge and its build. This statement grows as its
    // collect does.
    let grown = c.query(
        "UNWIND range(1, 3000) AS a UNWIND range(1, 1000) AS b WITH collect({i: a * 1000 + b}) AS l RETURN size(l)",
    );
    let most = MOST.load(Relaxed);
    // As a driver retries a transient refusal: the governor refuses while
    // memory is past the high-water mark, and narrows once it holds still.
    let began = std::time::Instant::now();
    let next = loop {
        match c.query("RETURN 1 AS x") {
            Ok(rows) => break Ok(rows),
            Err(e) if began.elapsed() < Duration::from_secs(10) && e.to_string().contains("TransientError") => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => break Err(e),
        }
    };
    BASE.store(0, Relaxed);
    engram_graph::stmt_memory::STATEMENT_SHARE_FLOOR.store(floor, Relaxed);
    drop(c);
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
    let told = match grown {
        Ok(rows) => panic!("a statement past the high-water mark with nothing left to give back was answered: {rows:?}"),
        Err(e) => e.to_string(),
    };
    assert!(
        told.contains("Neo.TransientError.General.MemoryPoolOutOfMemoryError")
            && told.contains("stopped to relieve the server's memory"),
        "the statement was not stopped by name: {told}"
    );
    assert!(engram_graph::stmt_memory::MEMORY_STOPS.load(Relaxed) > stops, "no stop was counted");
    assert!(
        most < CEILING_MB * MIB,
        "the process reached {} MiB of its {CEILING_MB} MiB ceiling before the stop",
        most / MIB
    );
    assert!(next.is_ok(), "the next statement was not answered within ten seconds: {next:?}");
}

/// AN IDLE TRANSACTION HOLDING MOST IS ROLLED BACK, AND THE SERVER STAYS
/// UNDER ITS CEILING (ledger L-2056's review). One session opens an explicit
/// transaction, writes thirty thousand nodes of a 4,000-character string
/// into it, about 120 MB buffered, and sends nothing more. Its buffered
/// writes were counted by no figure between its statements, and no stop
/// could take it: only its timeout ended it. The server idles at 82% of its
/// ceiling besides; with the transaction counted, the process is past the
/// high-water mark with nothing it holds for speed to give back and memory
/// not falling, and the reclaim rolls back the largest holder of the realm
/// holding most — the idle transaction — at once. Its session's next
/// statement is refused by name, nothing it wrote took effect, and the
/// process never reaches its ceiling.
#[test]
fn an_idle_transaction_holding_most_is_rolled_back_and_the_server_stays_under_its_ceiling() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (host, addr, handle, floor) = serve();
    calm();
    let mut s = log_on(addr);
    s.write_all(&msg(0x11, vec![map(&[])])).expect("begin");
    let begun = read_one(&mut s);
    let write = "UNWIND range(1, 30000) AS i CREATE (:T {i: i, s: $s})";
    let mut bytes = msg(0x10, vec![Pack::Value(Value::Str(write.into())), map(&[("s", Value::Str("x".repeat(4000)))]), map(&[])]);
    bytes.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    s.write_all(&bytes).expect("run+pull");
    let ran = read_one(&mut s);
    let pulled = loop {
        match read_one(&mut s) {
            (0x71, _) => {}
            other => break other,
        }
    };
    let held = engram_graph::stmt_memory::transaction_bytes();
    let failed = engram_graph::stmt_memory::TXNS_FAILED_FOR_MEMORY.load(Relaxed);
    MOST.store(0, Relaxed);
    BASE.store(CEILING_MB * MIB * 82 / 100, Relaxed);
    let began = std::time::Instant::now();
    while engram_graph::stmt_memory::TXNS_FAILED_FOR_MEMORY.load(Relaxed) == failed
        && began.elapsed() < Duration::from_secs(10)
    {
        std::thread::sleep(Duration::from_millis(20));
    }
    let rolled_back = engram_graph::stmt_memory::TXNS_FAILED_FOR_MEMORY.load(Relaxed) > failed;
    let after = engram_graph::stmt_memory::transaction_bytes();
    let most = MOST.load(Relaxed);
    s.write_all(&msg(0x10, vec![Pack::Value(Value::Str("RETURN 1 AS x".into())), map(&[]), map(&[])]))
        .expect("run");
    let next = read_one(&mut s);
    calm();
    let mut c = engram_test_tls::connect(addr).expect("connect");
    let began = std::time::Instant::now();
    let written = loop {
        match c.query("MATCH (t:T) RETURN count(t) AS n") {
            Ok(rows) => break Ok(rows),
            Err(e) if began.elapsed() < Duration::from_secs(10) && e.to_string().contains("TransientError") => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => break Err(e),
        }
    };
    engram_graph::stmt_memory::STATEMENT_SHARE_FLOOR.store(floor, Relaxed);
    drop((c, s));
    handle.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
    assert_eq!((begun.0, ran.0, pulled.0), (0x70, 0x70, 0x70), "the fixture: the transaction's write: {ran:?} {pulled:?}");
    assert!(
        held > 100 * MIB,
        "the fixture: an open transaction holding 30,000 buffered 4,000-character nodes is counted at {} MiB",
        held / MIB
    );
    assert!(rolled_back, "the reclaim did not roll back the idle transaction holding most within ten seconds");
    assert!(after < MIB, "what the rolled-back transaction held outlived it: {after} bytes");
    assert!(
        most < CEILING_MB * MIB,
        "the process reached {} MiB of its {CEILING_MB} MiB ceiling before the stop",
        most / MIB
    );
    let (code, message) = (next.1.get("code").cloned(), next.1.get("message").cloned());
    assert_eq!(next.0, 0x7F, "the next statement of a rolled-back transaction was answered: {next:?}");
    assert_eq!(code, Some(Value::Str("Neo.TransientError.General.MemoryPoolOutOfMemoryError".into())), "{message:?}");
    assert!(
        matches!(&message, Some(Value::Str(m)) if m.contains("rolled back to relieve the server's memory")),
        "the answer does not say why: {message:?}"
    );
    let written = written.expect("the count after the rollback");
    assert_eq!(written, vec![Value::List(vec![Value::Int(0)].into())], "a transaction rolled back for memory wrote");
}
