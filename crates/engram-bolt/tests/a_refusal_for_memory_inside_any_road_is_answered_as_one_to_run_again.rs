//! A statement refused for memory inside any road is answered as one to run
//! again, with what it held, and its refusal is counted once (ledger L-2650).
//!
//! Many roads hand on what a graph primitive answered wrapped as the graph's
//! own error (`map_err(RunError::Graph)`), or an expression's
//! (`map_err(RunError::Eval)`), where `RunError::from` lifts a refusal past
//! the statement's share out as the share's refusal. Wrapped, the refusal
//! reached its client as `Neo.ClientError.Statement.ExecutionFailed`, which
//! no driver runs again, its lines said `error graph`, and a read that gave
//! up at its share and came back wrapped was not taken for a give-up. The
//! statement's end answers its error lifted, so whatever road refused it,
//! its client is told `Neo.TransientError.General.MemoryPoolOutOfMemoryError`
//! with the statement's own figure, and its lines `refused past its share`.
//!
//! 2,000 Crates, each with a text of 12 KiB, and one Hub with a HAS to every
//! Crate, each HAS with a note of 12 KiB: about 24 MiB of each column. Each
//! statement reads a column whole by a different road — a walk of the
//! relationships' notes, a hop's filter count and a hop's top-k over the
//! Crates' texts, a collect of them — under a ceiling and a pool of four
//! fifths of a column with a share floor of its size, over Bolt and through
//! the engine. A statement refused is answered so on both, and moves the
//! refusal counters as one refusal at its own sizing: one in the total, one
//! for a full pool, none at the reclaim line, none refused by no share, no
//! stop; one answered moves none. At least one is refused: the fixture.
//!
//! In this tree each reads its column by a road that gives up at its share
//! (ledger L-2636) and leaves the statement to the general path, which
//! refuses it unwrapped: no statement here reaches its end with a refusal a
//! road wrapped, and none is asked to. What answers one, the engine's
//! statement end and then the server's judge, is held by their unit tests
//! (`stmt_memory::tests::a_statements_error_leaves_as_itself_and_every_refusal_for_memory_is_counted_once`
//! and `server::lift_then_judge_tests`).

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use engram_bolt::{BoltServer, Decoder, Pack, statement_failure_code};
use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{
    MEMORY_STOPS, OTHER_MEMORY_REFUSALS, POOL_FULL_REFUSALS, RECLAIM_LINE_REFUSALS, STATEMENT_BOUND_REFUSALS,
    STATEMENT_POOL, STATEMENT_SHARE_FLOOR,
};
use engram_graph::{Graph, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The ceiling, the pool and the counts are process-wide: the tests here run
/// one at a time.
static LOCK: Mutex<()> = Mutex::new(());

const SUCCESS: u8 = 0x70;
const FAILURE: u8 = 0x7F;
const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;

/// The 6.x driver's handshake: manifest v1, then the pick of 6.0.
const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, // magic
    0x00, 0x00, 0x01, 0xFF, // manifest v1
    0x00, 0x08, 0x08, 0x05, // 5.8 back to 5.0
    0x00, 0x02, 0x04, 0x04, // 4.4 back to 4.2
    0x00, 0x00, 0x00, 0x03, // 3.0
];
const PICK_6_0: [u8; 5] = [0x00, 0x00, 0x00, 0x06, 0x00];

const CRATES: i64 = 2_000;
const WIDE: usize = 12 * 1024;
/// What a walk holds of an entry beside its value's bytes: its id and the
/// value's place.
const ENTRY: u64 = 80;
/// What a column of the texts, or of the notes, holds read whole.
const COLUMN: u64 = CRATES as u64 * (WIDE as u64 + ENTRY);

/// The code a refusal for memory is answered with: one a driver runs again.
const TRANSIENT: &str = "Neo.TransientError.General.MemoryPoolOutOfMemoryError";

/// Each reads a column whole, by its own road.
const STATEMENTS: [&str; 4] = [
    "MATCH ()-[r:HAS]->() RETURN max(size(r.note)) AS m",
    "MATCH (h:Hub)-[:HAS]->(c:Crate) WHERE size(c.fill) > 100000 RETURN count(*) AS n",
    "MATCH (h:Hub)-[:HAS]->(c:Crate) RETURN c.k AS k ORDER BY c.fill DESC LIMIT 1",
    "MATCH (c:Crate) WITH c.k % 1 AS g, collect(c.fill) AS fs RETURN g, size(fs) AS n",
];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encodes");
    let mut out = Vec::new();
    for chunk in payload.chunks(u16::MAX as usize) {
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&[0, 0]);
    out
}

fn empty_map() -> Pack {
    Pack::Value(Value::Map(BTreeMap::new()))
}

/// Every reply in `bytes`: its tag and its first field, where that is a map.
fn replies(bytes: &[u8]) -> Vec<(u8, BTreeMap<String, Value>)> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes(bytes[at..at + 2].try_into().expect("2")) as usize;
        at += 2;
        if size == 0 {
            if !payload.is_empty() {
                let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                    panic!("a reply that is not a structure");
                };
                let m = match fields.into_iter().next().map(|f| f.into_value()) {
                    Some(Ok(Value::Map(m))) => m,
                    _ => BTreeMap::new(),
                };
                out.push((tag, m));
                payload.clear();
            }
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

fn text<'a>(m: &'a BTreeMap<String, Value>, k: &str) -> &'a str {
    match m.get(k) {
        Some(Value::Str(s)) => s,
        other => panic!("`{k}` is not a string: {other:?}"),
    }
}

fn session(g: &Arc<Graph>) -> BoltServer {
    let mut s = BoltServer::shared(Arc::clone(g));
    s.feed(&DRIVER_HANDSHAKE).expect("handshake");
    s.feed(&PICK_6_0).expect("pick");
    for tag in [HELLO, LOGON] {
        let r = replies(&s.feed(&msg(tag, vec![empty_map()])).expect("feed"));
        assert_eq!(r[0].0, SUCCESS, "{tag:#x} succeeds: {r:?}");
    }
    s
}

fn ddl(g: &Graph, q: &str, params: BTreeMap<String, Value>) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, params).unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
}

fn wide() -> BTreeMap<String, Value> {
    let mut params = BTreeMap::new();
    params.insert("t".to_string(), Value::Str("n".repeat(WIDE)));
    params
}

/// The Crates, each with its text, and one Hub with a HAS to every Crate,
/// each with its note.
fn world() -> Arc<Graph> {
    let g = Graph::new(Store::new(), Realm(2_650), Namespace(1));
    ddl(&g, &format!("UNWIND range(0, {}) AS i CREATE (:Crate {{k: i, fill: $t}})", CRATES - 1), wide());
    ddl(&g, "CREATE (:Hub {id: 0})", BTreeMap::new());
    ddl(&g, "MATCH (h:Hub), (c:Crate) CREATE (h)-[:HAS {note: $t}]->(c)", wide());
    g.set_columnar_scans(true);
    Arc::new(g)
}

/// A ceiling, and a pool with a share floor of its size, put back as it
/// drops.
struct Governed(u64, u64, u64);

impl Governed {
    fn with_pool(pool: u64) -> Governed {
        Governed(
            MEMORY_MAX_MB.swap(4_000, Relaxed),
            STATEMENT_POOL.swap(pool, Relaxed),
            STATEMENT_SHARE_FLOOR.swap(pool, Relaxed),
        )
    }
}

impl Drop for Governed {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.0, Relaxed);
        STATEMENT_POOL.store(self.1, Relaxed);
        STATEMENT_SHARE_FLOOR.store(self.2, Relaxed);
    }
}

/// The refusal counters: the total, a full pool's, the reclaim line's, those
/// refused by no share, and the stops for memory.
fn counters() -> [u64; 5] {
    [
        STATEMENT_BOUND_REFUSALS.load(Relaxed),
        POOL_FULL_REFUSALS.load(Relaxed),
        RECLAIM_LINE_REFUSALS.load(Relaxed),
        OTHER_MEMORY_REFUSALS.load(Relaxed),
        MEMORY_STOPS.load(Relaxed),
    ]
}

fn moved(before: [u64; 5], after: [u64; 5]) -> [u64; 5] {
    std::array::from_fn(|i| after[i] - before[i])
}

/// One refusal at the statement's own sizing, the pool full.
const ONE_REFUSAL: [u64; 5] = [1, 1, 0, 0, 0];

/// How a statement ended over Bolt: its FAILURE's code and message, or
/// `None` where it was answered; and the refusal counters it moved.
struct OverBolt {
    failed: Option<(String, String)>,
    moved: [u64; 5],
}

fn over_bolt(g: &Arc<Graph>, q: &str) -> OverBolt {
    let mut s = session(g);
    let mut bytes = msg(RUN, vec![Pack::Value(Value::Str(q.into())), empty_map(), empty_map()]);
    let mut all = BTreeMap::new();
    all.insert("n".to_string(), Value::Int(-1));
    bytes.extend(msg(PULL, vec![Pack::Value(Value::Map(all))]));
    let before = counters();
    let r = {
        let _governed = Governed::with_pool(COLUMN * 4 / 5);
        replies(&s.feed(&bytes).expect("run and pull"))
    };
    let after = counters();
    OverBolt {
        failed: r
            .iter()
            .find(|(tag, _)| *tag == FAILURE)
            .map(|(_, m)| (text(m, "code").to_string(), text(m, "message").to_string())),
        moved: moved(before, after),
    }
}

/// How a statement ended through the engine, and the refusal counters it
/// moved.
fn through_the_engine(g: &Graph, q: &str) -> (Result<usize, RunError>, [u64; 5], engram_cypher::Stmt) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let before = counters();
    let answer = {
        let _governed = Governed::with_pool(COLUMN * 4 / 5);
        run_stmt(g, &s, BTreeMap::new()).map(|r| r.rows.len())
    };
    (answer, moved(before, counters()), s)
}

/// The figure a refusal's message names, where it is the share's refusal's:
/// `the statement held <n> MB of working memory …`.
fn held_named(message: &str) -> Option<u64> {
    let rest = message.strip_prefix("the statement held ")?;
    let (n, tail) = rest.split_once(' ')?;
    if !tail.starts_with("MB of working memory") {
        return None;
    }
    n.parse().ok()
}

/// A STATEMENT REFUSED FOR MEMORY INSIDE ANY ROAD IS ANSWERED AS ONE TO RUN
/// AGAIN, WITH WHAT IT HELD, AND ITS REFUSAL IS COUNTED ONCE (ledger L-2650).
#[test]
fn a_statement_refused_for_memory_inside_any_road_is_answered_as_one_to_run_again_and_counted_once() {
    let _held = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let g = world();
    let mut refused = Vec::new();
    for q in STATEMENTS {
        let bolt = over_bolt(&g, q);
        let (answer, engine_moved, parsed) = through_the_engine(&g, q);
        match &bolt.failed {
            Some((code, message)) => {
                assert_eq!(
                    code, TRANSIENT,
                    "`{q}` was refused over Bolt with another code than a refusal for memory's: {message}"
                );
                let held = held_named(message)
                    .unwrap_or_else(|| panic!("`{q}`'s refusal does not name what the statement held: {message}"));
                assert!(held >= 1, "`{q}`'s refusal names no memory held: {message}");
                assert_eq!(
                    bolt.moved, ONE_REFUSAL,
                    "`{q}` refused over Bolt did not move the counters as one refusal at its own sizing"
                );
                refused.push(q);
            }
            None => assert_eq!(bolt.moved, [0; 5], "`{q}` answered over Bolt moved the refusal counters"),
        }
        match &answer {
            Err(e) => {
                assert!(
                    matches!(e, RunError::StatementMemory { held_mb } if *held_mb >= 1),
                    "`{q}` was refused through the engine as other than the share's refusal: {e:?}"
                );
                assert_eq!(statement_failure_code(e, &parsed), TRANSIENT, "`{q}`'s refusal is not one to run again");
                assert_eq!(
                    engram_bolt::server::run_ended(&answer, None),
                    "refused past its share",
                    "`{q}`'s lines do not say it was refused past its share"
                );
                assert_eq!(
                    engine_moved, ONE_REFUSAL,
                    "`{q}` refused through the engine did not move the counters as one refusal"
                );
            }
            Ok(_) => assert_eq!(engine_moved, [0; 5], "`{q}` answered through the engine moved the refusal counters"),
        }
        assert_eq!(
            bolt.failed.is_some(),
            answer.is_err(),
            "`{q}` was refused one way and answered the other: over Bolt {:?}, through the engine {answer:?}",
            bolt.failed
        );
    }
    assert!(!refused.is_empty(), "the fixture: no statement here was refused for memory");
}
