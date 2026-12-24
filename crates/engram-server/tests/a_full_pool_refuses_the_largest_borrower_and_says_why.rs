// Real sockets, threads and a real clock: whether a refused statement's
// bytes leave the pool's reckoning once its client has gone is the
// behaviour under test.
#![allow(clippy::disallowed_methods)]
//! The work-conserving statement share's figures (ledger L-2525): what the
//! statements refused and not yet unwound hold, what the statements in
//! flight borrow past their equal share, the largest step of each kind a
//! meter grew by, and the refusals by why, which add up to the unlabelled
//! total. And what a refused statement counts as leaving goes when its
//! client drops its connection mid-statement.
//!
//! The process's statements are metered here as a governed server's are,
//! with no governor sampling: the test sets the ceiling's figure, the pool
//! and the share floor itself, and puts them back. The tests share those
//! figures, so they run one at a time.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_graph::stmt_memory::{
    HolderKind, LARGEST_STEP_BYTES, POOL_FULL_REFUSALS, RECLAIM_LINE_REFUSALS, STATEMENT_BOUND_REFUSALS,
    STATEMENT_POOL, STATEMENT_SHARE_FLOOR, StatementName, holders, leaving_bytes, named_holders,
    refuse_past_their_share, sample_borrowed_bytes, with_statement_name,
};
use engram_graph::{Graph, ReclaimRung, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_server::config::SecurityConfig;
use engram_server::metrics::render;
use engram_server::{ServerConfig, run_server_with_config};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

const MIB: u64 = 1024 * 1024;

static SERIAL: Mutex<()> = Mutex::new(());

/// The ceiling's figure, the pool and the share floor as a test sets them,
/// put back however it ends: statements metered, and their share what the
/// pool and the floor make it.
struct Figures(u64, u64, u64);

impl Figures {
    /// Statements metered, with no pool: nothing bounds them yet.
    fn metered() -> Figures {
        Figures(
            engram_graph::interp::MEMORY_MAX_MB.swap(1000, Relaxed),
            STATEMENT_POOL.swap(0, Relaxed),
            STATEMENT_SHARE_FLOOR.load(Relaxed),
        )
    }

    /// A pool of a byte and a floor of 1 MiB: every statement's share is
    /// 1 MiB, and the pool is full while statements hold anything.
    fn share_of_a_mebibyte(&self) {
        self.pool_of(1);
    }

    /// A pool of `pool` bytes and a floor of 1 MiB.
    fn pool_of(&self, pool: u64) {
        STATEMENT_SHARE_FLOOR.store(MIB, Relaxed);
        STATEMENT_POOL.store(pool, Relaxed);
    }

    /// No pool again: nothing bounds the statements.
    fn unbounded(&self) {
        STATEMENT_POOL.store(0, Relaxed);
        STATEMENT_SHARE_FLOOR.store(self.2, Relaxed);
    }
}

impl Drop for Figures {
    fn drop(&mut self) {
        engram_graph::interp::MEMORY_MAX_MB.store(self.0, Relaxed);
        STATEMENT_POOL.store(self.1, Relaxed);
        STATEMENT_SHARE_FLOOR.store(self.2, Relaxed);
    }
}

fn run(g: &Graph, src: &str) -> Result<usize, RunError> {
    let stmt = engram_cypher::parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows.len())
}

/// The value of the sample `series` in the exposition `text`.
fn sample(text: &str, series: &str) -> u64 {
    text.lines()
        .find_map(|l| l.strip_prefix(series).and_then(|rest| rest.strip_prefix(' ')))
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| panic!("no sample `{series}` in the exposition"))
}

const TOTAL: &str = "engram_memory_statement_bound_refusals_total";
const POOL_FULL: &str = "engram_memory_statement_bound_refusals_by_reason_total{reason=\"pool_full\"}";
const RECLAIM_LINE: &str = "engram_memory_statement_bound_refusals_by_reason_total{reason=\"reclaim_line\"}";
const LEAVING: &str = "engram_memory_statement_leaving_bytes";
const BORROWED: &str = "engram_memory_statement_borrowed_bytes";

/// THE SHARE'S FIGURES ARE EXPORTED AND MOVE, AND THE REASONS ADD UP TO THE
/// TOTAL. A query iterating a list of a million values, held on its meter,
/// is parked in the rebuild of the declared index it seeks. Under a share of
/// 1 MiB it borrows past its share: the borrowed bytes say so at the next
/// sample. The reclaim line refuses it: what it holds is leaving until it
/// ends, and the refusal is counted as the line's. A second query collects
/// past its share over the full pool and is refused at its own sizing,
/// counted as the full pool's. Released, the first ends refused, and nothing
/// is leaving. Every refusal is in the unlabelled total and in one reason,
/// and the total is the reasons' sum. A query of rows, an algorithm's state
/// and the list leave a largest step of each kind.
#[test]
fn the_share_figures_are_exported_and_move_and_the_reasons_add_up_to_the_total() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::metered();
    let g = Arc::new(Graph::new(Store::new(), Realm(62), Namespace(1)));
    run(&g, "UNWIND range(1, 200) AS i CREATE (:B {k: i})").expect("the fixture's nodes");
    run(&g, "CREATE INDEX b_k FOR (n:B) ON (n.k)").expect("the declared index");
    let _ = g.warm();
    // The reclaim takes an index this small, and one read this lately.
    let scale = (
        engram_graph::RECLAIM_SMALL_FLOOR.swap(0, Relaxed),
        engram_graph::RECLAIM_HOT_EPOCHS.swap(0, Relaxed),
    );
    let went = g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures;
    engram_graph::RECLAIM_SMALL_FLOOR.store(scale.0, Relaxed);
    engram_graph::RECLAIM_HOT_EPOCHS.store(scale.1, Relaxed);
    assert_eq!(went, 1, "the fixture: the index went");
    const CONN: u64 = 6_201;
    const LARGE: &str = "UNWIND range(1, 1000000) AS i MATCH (n:B {k: i}) RETURN count(n) AS n";
    let (parked_tx, parked) = std::sync::mpsc::channel::<()>();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let large = {
        let g = Arc::clone(&g);
        let name = Arc::new(StatementName {
            conn: CONN,
            text: Arc::from(LARGE),
            began_ms: 0,
            digest: [0x62; 8],
        });
        std::thread::spawn(move || {
            engram_graph::set_build_reserved_hook_for_test(Some(Box::new(move || {
                let _ = parked_tx.send(());
                let _ = released.recv_timeout(Duration::from_secs(30));
            })));
            let out = with_statement_name(Some(name), || run(&g, LARGE));
            engram_graph::set_build_reserved_hook_for_test(None);
            out
        })
    };
    let was_parked = parked.recv_timeout(Duration::from_secs(20)).is_ok();
    let held = named_holders()
        .into_iter()
        .find(|h| h.name.as_ref().is_some_and(|n| n.conn == CONN))
        .map_or(0, |h| h.look.held);
    let before = (
        STATEMENT_BOUND_REFUSALS.load(Relaxed),
        POOL_FULL_REFUSALS.load(Relaxed),
        RECLAIM_LINE_REFUSALS.load(Relaxed),
    );
    figures.share_of_a_mebibyte();
    let borrowed = sample_borrowed_bytes();
    let exported_borrowed = sample(&render(None), BORROWED);
    let refused = refuse_past_their_share(1);
    let leaving = leaving_bytes();
    let exported_leaving = sample(&render(None), LEAVING);
    let own = run(&g, "UNWIND range(1, 300000) AS i RETURN size(collect(i)) AS n");
    figures.unbounded();
    drop(release);
    let large = large.join().expect("the large statement's thread");
    let left = leaving_bytes();
    // A query of rows and an algorithm's state, unbounded.
    let rows = run(&g, "UNWIND range(1, 20000) AS i RETURN i");
    let ranked = run(&g, "CALL engram.algo.pageRank.stream({nodeLabels: ['B']}) YIELD nodeId RETURN count(nodeId) AS n");
    let text = render(None);
    drop(figures);
    assert!(was_parked, "the fixture: the large statement never reached the build of the index it seeks");
    assert!(held > 8 * MIB, "the fixture: the large statement held {held} bytes on its meter");
    assert!(borrowed >= held - MIB, "the borrowed bytes {borrowed} are not what it held past its share of 1 MiB");
    assert_eq!(exported_borrowed, borrowed, "the borrowed bytes were not exported as sampled");
    assert_eq!(refused.len(), 1, "the reclaim line did not refuse the statement past its share");
    assert_eq!(leaving, refused[0].1, "what the refused statement held was not counted as leaving");
    assert_eq!(exported_leaving, leaving, "the leaving bytes were not exported");
    assert!(matches!(own, Err(RunError::StatementMemory { .. })), "{own:?}");
    assert!(matches!(large, Err(RunError::StatementMemory { .. })), "{large:?}");
    assert_eq!(left, 0, "a refused statement that ended left {left} bytes counted as leaving");
    assert_eq!(sample(&text, LEAVING), 0);
    assert!(rows.is_ok() && ranked.is_ok(), "{rows:?} {ranked:?}");
    let now = (sample(&text, TOTAL), sample(&text, POOL_FULL), sample(&text, RECLAIM_LINE));
    assert_eq!(
        (now.0 - before.0, now.1 - before.1, now.2 - before.2),
        (2, 1, 1),
        "one refusal for each reason, each in the total"
    );
    assert_eq!(now.0, now.1 + now.2, "the unlabelled total is not the sum of the reasons");
    for (i, kind) in ["rows", "structure", "list"].into_iter().enumerate() {
        let series = format!("engram_memory_statement_largest_step_bytes{{kind=\"{kind}\"}}");
        let step = sample(&text, &series);
        assert!(step > 0, "no step of a {kind} was kept");
        assert_eq!(step, LARGEST_STEP_BYTES[i].load(Relaxed), "the {kind} step exported is not the one kept");
    }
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
/// timeout.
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
        other => panic!("{what}: expected 0x{tag:02X}, got {other:?}"),
    }
}

/// A connection at Ready, over the harness's TLS.
fn open(addr: SocketAddr) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).expect("version");
    sock.write_all(&msg(HELLO, vec![map(&[("user_agent", s("share-test/1"))])])).expect("hello");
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

/// A server on loopback with two engine workers, no authentication, serving
/// the harness's TLS.
fn serve() -> SocketAddr {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = ServerConfig {
        workers: 2,
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(30)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = run_server_with_config(listener, || (Store::new(), Realm(63), Namespace(1)), cfg);
    });
    addr
}

/// A query that holds a list of a million values on its meter and then
/// streams for longer than any test waits, sizing small lists as it goes:
/// 9 × 10¹² rows, none of which satisfies its filter.
const HOLDING: &str = "UNWIND range(1, 1000000) AS i UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b \
                       WITH i, a, b WHERE i + a + b < 0 RETURN count(*) AS n";

/// A query beside it, in the same realm, that streams as long holding
/// little.
const BESIDE: &str = "UNWIND range(1, 3000) AS i UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b \
                      WITH i, a, b WHERE i + a + b < 0 RETURN count(*) AS n";

/// The statement holding more than `over` on its meter, by id and what it
/// holds, once that has held still for 100 ms; `None` if none did within
/// 30 s.
fn holding_still(over: u64) -> Option<(u64, u64)> {
    let began = Instant::now();
    let mut seen: Option<(u64, u64)> = None;
    while began.elapsed() < Duration::from_secs(30) {
        let now = holders()
            .into_iter()
            .find(|h| h.kind == HolderKind::Statement && h.held > over)
            .map(|h| (h.id, h.held));
        match (seen, now) {
            (Some((id, was)), Some((at, held))) if id == at && was.abs_diff(held) < MIB => return Some((id, held)),
            _ => seen = now,
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

/// The statements in flight.
fn statements() -> usize {
    holders().iter().filter(|h| h.kind == HolderKind::Statement).count()
}

/// A STATEMENT PAST ITS SHARE IS ANSWERED WHILE THE POOL HAS ROOM, AND ONE
/// REFUSED AT THE LINE AND LEFT BY ITS CLIENT MID-STATEMENT LEAVES NOTHING
/// COUNTED AS LEAVING (ledger L-2525). Over the wire, a query holds a
/// million values on its meter and streams, and a second in the same realm
/// streams holding little. The pool is set to half again what the first
/// holds, so its equal share, half the pool, is three quarters of what it
/// holds: it is past its share with the pool not full, and it runs on,
/// sizing as it goes, refused by no one. The reclaim line refuses it, and its
/// client drops the connection at once. Once it has unwound, nothing is
/// counted as leaving, its meter is gone, and the worker it held answers the
/// next statement.
#[test]
fn a_statement_refused_at_the_line_and_left_by_its_client_mid_statement_leaves_nothing_leaving() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let figures = Figures::metered();
    let addr = serve();
    let mut beside = open(addr);
    send_run(&mut beside, BESIDE);
    let mut gone = open(addr);
    send_run(&mut gone, HOLDING);
    let holding = holding_still(8 * MIB);
    let began = Instant::now();
    while statements() < 2 && began.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(5));
    }
    let both = statements();
    let (id, held) = holding.unwrap_or((0, 0));
    let before = STATEMENT_BOUND_REFUSALS.load(Relaxed);
    figures.pool_of(held + held / 2);
    let borrowed = sample_borrowed_bytes();
    // It sizes the small lists it unwinds as it streams: each sizing past
    // its share, the pool with room.
    std::thread::sleep(Duration::from_millis(300));
    let while_room = STATEMENT_BOUND_REFUSALS.load(Relaxed) - before;
    let ran_on = holders().iter().any(|h| h.id == id);
    let line_before = RECLAIM_LINE_REFUSALS.load(Relaxed);
    let refused = refuse_past_their_share(1);
    let _ = gone.get_ref().shutdown(std::net::Shutdown::Both);
    drop(gone);
    let line = RECLAIM_LINE_REFUSALS.load(Relaxed) - line_before;
    let began = Instant::now();
    let unwound = || leaving_bytes() == 0 && !holders().iter().any(|h| h.id == id);
    while !unwound() && began.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(5));
    }
    figures.unbounded();
    let left = leaving_bytes();
    let still_held = holders().iter().any(|h| h.id == id);
    // The worker it held answers.
    let mut next = open(addr);
    send_run(&mut next, "RETURN 1 AS n");
    let answered = read_one(&mut next);
    let row = read_one(&mut next);
    drop((beside, next));
    drop(figures);
    assert!(holding.is_some(), "the fixture: the query never held a million values on its meter");
    assert_eq!(both, 2, "the fixture: the two queries were not in flight together");
    assert!(borrowed > held / 8, "the borrowed bytes {borrowed} are not what it held past its share");
    assert_eq!(while_room, 0, "a statement past its share was refused while the pool had room");
    assert!(ran_on, "the statement past its share did not run on while the pool had room");
    assert_eq!(refused.len(), 1, "the reclaim line did not refuse the query past its share alone");
    assert_eq!(refused[0].0.look.id, id, "the reclaim line refused another statement");
    assert!(refused[0].1 > 8 * MIB, "the refusal named less than the query held");
    assert_eq!(line, 1, "the line's refusal was not counted");
    assert_eq!(left, 0, "a refused statement whose client left mid-statement left {left} bytes counted as leaving");
    assert!(!still_held, "the refused statement's meter outlived it");
    assert!(matches!(answered, Some((SUCCESS, _))), "the next RUN: {answered:?}");
    assert_eq!(row, Some((RECORD, vec![Value::List(vec![Value::Int(1)].into())])), "the next RUN's row");
}
