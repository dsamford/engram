// Real sockets, threads and a real clock: which worker sleeps, and what a stop ends, are the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! A label's column is gathered in turn on a server's workers (ledger L-2708), and leaves them their work.
//!
//! - More statements than workers want one cold column: a one-row seek is answered while the first gather reads
//!   nothing at all. A statement that waits for another's gather sleeps on its worker, so with no bound on them every
//!   worker slept and nothing was answered until the gather ended.
//! - A gather whose client has gone reads on and keeps its column, for those who wait and for the client's next try.
//! - But not through a stop of its server, which ends it: nobody waits any more, and a stop that waited for a label
//!   of a million records would run past the time it is given.
//!
//! All of that with `gathers_in_turn`, which is off by default: a statement then waits for no other's gather (ledger
//! L-2721).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_graph::{Graph, MergeRaceHook};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

/// The columns kept and the bound on waiters are the process's: one test at a time.
static LOCK: Mutex<()> = Mutex::new(());

fn one_at_a_time() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

const ITEMS: i64 = 3_000;
const THE_MOST: &str = "MATCH (n:Item) RETURN max(n.p) AS m";

/// A database on `workers` engine workers, no lane and no standby worker, over loopback and the harness's TLS, with the
/// items and one `:Small`; and its graph, whose columns are gathered record by record.
fn served(workers: usize) -> (Host, SocketAddr, Arc<Graph>) {
    served_with(workers, ServerConfig { gathers_in_turn: true, ..ServerConfig::default() })
}

/// [`served`], the rest of its configuration `cfg`'s.
fn served_with(workers: usize, cfg: ServerConfig) -> (Host, SocketAddr, Arc<Graph>) {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let host = Host::start(
        || (Store::new(), Realm(1), Namespace(1)),
        ServerConfig {
            workers,
            lane_workers: 0,
            standby_workers: Some(0),
            security: Some(Arc::new(sec)),
            read_timeout: None,
            ..cfg
        },
        HostOptions {
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the host boots");
    let served = host.serve(TcpListener::bind("127.0.0.1:0").expect("bind")).expect("serve");
    let addr = served.local_addr();
    let mut sock = open(addr, Duration::from_secs(60));
    for q in [format!("UNWIND range(1, {ITEMS}) AS i CREATE (:Item {{p: i}}){}", ", (:Filler)".repeat(10)), "CREATE (:Small {k: 7})".to_string()] {
        send_run(&mut sock, &q);
        expect(&mut sock, SUCCESS, "the fixture's RUN");
        expect(&mut sock, SUCCESS, "the fixture's PULL");
    }
    let g = host.graphs().into_iter().find(|g| g.coordinate() == (Realm(1), Namespace(1))).expect("the served graph");
    g.set_columnar_scans(true);
    // Ten nodes of another label after each item: past the scan's budget, so
    // its column is gathered record by record.
    g.set_columnar_column_budget_factor(1);
    (host, addr, g)
}

/// Holds the next gather of `g` before its first read until `let_go` is set, and, where `stopped`, until its statement
/// has been stopped as well. What is answered is set once it is held so; `began`, once it has begun: a client that
/// leaves before that is one whose statement never ran.
fn hold_a_gather(g: &Graph, stopped: bool, let_go: &Arc<AtomicBool>, began: &Arc<AtomicBool>) -> Arc<AtomicBool> {
    let held = Arc::new(AtomicBool::new(false));
    let hook: MergeRaceHook = {
        let (held, let_go, begun) = (Arc::clone(&held), Arc::clone(let_go), Arc::clone(began));
        Arc::new(move |_: &Graph| {
            begun.store(true, Ordering::Release);
            // Bounded, so a test that fails cannot hang its server's stop.
            let since = Instant::now();
            let within = || since.elapsed() < Duration::from_secs(60);
            while stopped && !engram_graph::cancel_requested() && within() {
                std::thread::sleep(Duration::from_millis(5));
            }
            held.store(true, Ordering::Release);
            while !let_go.load(Ordering::Acquire) && within() {
                std::thread::sleep(Duration::from_millis(5));
            }
        })
    };
    g.set_column_gather_hook_for_test(false, Some(hook));
    held
}

/// Whether `done` holds within 30 s, looked at every 10 ms.
fn within_30_s(done: impl Fn() -> bool) -> bool {
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(30) {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    done()
}

/// The property columns statements have kept in this process.
fn kept() -> u64 {
    engram_graph::counters::PROP_COLUMNS_KEPT.load(Ordering::Relaxed)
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

/// The next message, or `None` when nothing came before the socket's read
/// timeout, or the connection closed.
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
        None => panic!("{what}: no answer"),
    }
}

/// A connection at Ready, its reads bounded by `within`.
fn open(addr: SocketAddr, within: Duration) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(within)).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(HELLO, vec![map(&[("user_agent", s("gathers-in-turn-test/1"))])])).expect("hello");
    expect(&mut sock, SUCCESS, "HELLO");
    sock.write_all(&msg(LOGON, vec![map(&[("scheme", s("none"))])])).expect("logon");
    expect(&mut sock, SUCCESS, "LOGON");
    sock
}

/// RUN `query` and PULL everything.
fn send_run(sock: &mut Stream, query: &str) {
    let mut bytes = msg(RUN, vec![Pack::Value(s(query)), map(&[]), map(&[])]);
    bytes.extend(msg(PULL, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&bytes).expect("run");
}

/// The one integer a statement sent by [`send_run`] answered; `None` for a failure, or for no answer in the socket's
/// time.
fn integer(sock: &mut Stream) -> Option<i64> {
    if read_one(sock)?.0 != SUCCESS {
        return None;
    }
    let (tag, row) = read_one(sock)?;
    if tag != RECORD || read_one(sock)?.0 != SUCCESS {
        return None;
    }
    match row.first() {
        Some(Value::List(l)) => match l.first() {
            Some(Value::Int(n)) => Some(*n),
            _ => None,
        },
        _ => None,
    }
}

/// MORE STATEMENTS THAN WORKERS WANT ONE COLD COLUMN, and a one-row seek is answered all the same while the first of
/// them reads nothing: no more than half the workers sleep.
#[test]
fn a_seek_is_answered_while_more_statements_than_workers_want_one_cold_column() {
    let _one = one_at_a_time();
    let (host, addr, g) = served(4);
    let mut asking: Vec<Stream> = (0..6).map(|_| open(addr, Duration::from_secs(90))).collect();
    let mut seeking = open(addr, Duration::from_secs(15));
    let let_go = Arc::new(AtomicBool::new(false));
    let held = hold_a_gather(&g, false, &let_go, &Arc::default());
    send_run(&mut asking[0], THE_MOST);
    let was_held = within_30_s(|| held.load(Ordering::Acquire));
    for sock in &mut asking[1..] {
        send_run(sock, THE_MOST);
    }
    // Every worker has taken what it can by now.
    std::thread::sleep(Duration::from_millis(500));
    send_run(&mut seeking, "MATCH (s:Small {k: 7}) RETURN s.k AS k");
    let sought = integer(&mut seeking);
    let_go.store(true, Ordering::Release);
    let answers: Vec<Option<i64>> = asking.iter_mut().map(integer).collect();
    drop((asking, seeking, g));
    let report = host.shutdown(Duration::from_secs(30));
    assert!(was_held, "the fixture: no gather began");
    assert_eq!(sought, Some(7), "a one-row seek was not answered while statements wanted a cold column");
    assert_eq!(answers, vec![Some(ITEMS); 6], "a statement over the column was answered wrong");
    assert!(report.complete(), "{report:?}");
}

/// A SERVER STARTED WITH NEITHER FLAG has no build thread and its gathers take no turns: while one statement's gather is
/// held, another over the same column is answered.
#[test]
fn a_server_told_nothing_has_its_statements_wait_for_no_other() {
    let _one = one_at_a_time();
    assert!(!ServerConfig::default().index_build_thread, "a server runs the index-build thread unasked");
    let (host, addr, g) = served_with(2, ServerConfig::default());
    let let_go = Arc::new(AtomicBool::new(false));
    let held = Arc::new(AtomicBool::new(false));
    let hook: MergeRaceHook = {
        let (held, let_go) = (Arc::clone(&held), Arc::clone(&let_go));
        Arc::new(move |_: &Graph| {
            // The first alone is held, and for a time.
            if !held.swap(true, Ordering::AcqRel) {
                within_30_s(|| let_go.load(Ordering::Acquire));
            }
        })
    };
    g.set_column_gather_hook_for_test(false, Some(hook));
    let mut first = open(addr, Duration::from_secs(60));
    let mut second = open(addr, Duration::from_secs(15));
    send_run(&mut first, THE_MOST);
    let was_held = within_30_s(|| held.load(Ordering::Acquire));
    send_run(&mut second, THE_MOST);
    let beside = integer(&mut second);
    let_go.store(true, Ordering::Release);
    let its = integer(&mut first);
    drop((first, second, g));
    let report = host.shutdown(Duration::from_secs(30));
    assert!(was_held, "the fixture: no gather began");
    assert_eq!(beside, Some(ITEMS), "a statement waited for another's gather on a server nobody told to have it wait");
    assert_eq!(its, Some(ITEMS));
    assert!(report.complete(), "{report:?}");
}

/// A GATHER WHOSE CLIENT HAS GONE KEEPS ITS COLUMN, its server serving on.
#[test]
fn a_gather_whose_client_has_gone_keeps_its_column() {
    let _one = one_at_a_time();
    let (host, addr, g) = served(1);
    let let_go = Arc::new(AtomicBool::new(true));
    let began = Arc::new(AtomicBool::new(false));
    let held = hold_a_gather(&g, true, &let_go, &began);
    let before = kept();
    let mut leaving = open(addr, Duration::from_secs(60));
    send_run(&mut leaving, THE_MOST);
    assert!(within_30_s(|| began.load(Ordering::Acquire)), "the fixture: no gather began");
    drop(leaving);
    let was_stopped = within_30_s(|| held.load(Ordering::Acquire));
    let was_kept = within_30_s(|| kept() > before);
    drop(g);
    let report = host.shutdown(Duration::from_secs(30));
    assert!(was_stopped, "the fixture: no gather was stopped by its client's leaving");
    assert!(was_kept, "a gather whose client had gone kept nothing");
    assert!(report.complete(), "{report:?}");
}

/// A STOP OF THE SERVER ENDS IT: the same gather, its client gone, held until the server has begun to stop, keeps
/// nothing, and the stop does not wait for its label.
#[test]
fn a_server_that_stops_ends_a_gather_that_reads_on() {
    let _one = one_at_a_time();
    let (host, addr, g) = served(1);
    let let_go = Arc::new(AtomicBool::new(false));
    let began = Arc::new(AtomicBool::new(false));
    let held = hold_a_gather(&g, true, &let_go, &began);
    let before = kept();
    let mut leaving = open(addr, Duration::from_secs(60));
    send_run(&mut leaving, THE_MOST);
    assert!(within_30_s(|| began.load(Ordering::Acquire)), "the fixture: no gather began");
    drop(leaving);
    let was_stopped = within_30_s(|| held.load(Ordering::Acquire));
    let closing = {
        let host = host.clone();
        std::thread::spawn(move || host.shutdown(Duration::from_secs(30)))
    };
    // The stop is asked before the close waits for anything.
    std::thread::sleep(Duration::from_millis(500));
    let released = Instant::now();
    let_go.store(true, Ordering::Release);
    drop(g);
    let report = closing.join().expect("the close returns");
    let took = released.elapsed();
    assert!(was_stopped, "the fixture: no gather was stopped by its client's leaving");
    assert!(report.complete(), "{report:?}");
    assert_eq!(kept(), before, "a gather read on through its server's stop");
    assert!(took < Duration::from_secs(15), "the stop took {took:?} once the gather was let go");
}
