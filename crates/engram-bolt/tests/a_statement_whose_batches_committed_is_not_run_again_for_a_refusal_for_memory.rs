#![allow(clippy::disallowed_methods)]
//! A STATEMENT WHOSE BATCHES COMMITTED IS NOT RUN AGAIN FOR A REFUSAL FOR
//! MEMORY (ledger L-2650, beside L-2640).
//!
//! A statement's end answers a refusal for memory that a road wrapped as an
//! expression's error as the refusal it is: one to run again. Wrapped, it
//! was answered `ArgumentError`, which no driver runs again; so were a
//! statement whose `CALL { … } IN TRANSACTIONS` batches had committed
//! refused so, that accident alone would have kept it from a second run.
//! Lifted, what keeps it is the rule for a statement that took effect
//! (ledger L-1947): its refusal is answered
//! `Neo.ClientError.Statement.ExecutionFailed`, saying its writes were
//! committed, and the server does not run it again.
//!
//! The refused body: for each `:K`, the size of a list of 10^18 values,
//! which the allocator cannot give. Alone, a read, it is answered as the
//! transient refusal it is. After thirty rows in batches of ten have
//! committed a node each, the statement writes, and a statement that writes
//! runs every part on the general path: the columnar lanes stand aside for a
//! transaction that records what it reads (ledger L-2285), and the general
//! path lifts the refusal through `?`. No known road hands a wrapped refusal
//! to a statement whose batches committed, and in this tree none hands one
//! to the body alone either: it comes back unwrapped. What answers a wrapped
//! one, the engine's statement end and then the server's judge by what took
//! effect, is held by the server's unit test
//! (`server::lift_then_judge_tests`) and, end to end over Bolt, by
//! `a_refusal_for_memory_inside_any_road_is_answered_as_one_to_run_again`;
//! this holds the answer to the lifted refusal: `ExecutionFailed`, its writes
//! committed, its batches there once, nothing run again, and, with nothing
//! taken effect, the transient code. No ceiling is governed, so no share
//! refuses anything: each refusal is counted once, at the statement's end,
//! as one no share refused.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard};

use engram_bolt::{BoltServer, Decoder, Pack};
use engram_cypher::{Value, parse_any};
use engram_graph::stmt_memory::{OTHER_MEMORY_REFUSALS, POOL_FULL_REFUSALS, STATEMENT_BOUND_REFUSALS};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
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

/// For each `:K`, the size of a list of `k.v` times 10^18 values, which the
/// allocator cannot give.
const REFUSED_BODY: &str = "MATCH (k:K) RETURN k.v AS v, size(range(0, k.v * 1000000000000000000)) AS huge";

/// Thirty rows in batches of ten, each row a node of its own, and after the
/// batches the refused body, as a `CALL` that writes nothing.
fn refused_after_batches() -> String {
    format!(
        "UNWIND range(1, 30) AS i CALL {{ WITH i CREATE (:N {{i: i}}) }} IN TRANSACTIONS OF 10 ROWS \
         WITH count(*) AS c CALL {{ {REFUSED_BODY} }} RETURN c, v, huge"
    )
}

/// What a statement refused once it took effect is answered with.
const TOOK_EFFECT_CODE: &str = "Neo.ClientError.Statement.ExecutionFailed";
const TOOK_EFFECT: &str = "the statement was refused once it had taken effect:";
const COMMITTED: &str = "what 3 batches of its CALL { ... } IN TRANSACTIONS, of 30 rows, had committed before it was \
                         refused stands, and nothing it wrote after them does";

/// What a refusal for memory that took no effect is answered with.
const TRANSIENT: &str = "Neo.TransientError.General.MemoryPoolOutOfMemoryError";
const HELD: &str = "the statement held ";

/// Counted where a statement's end lifts a refusal for memory a road wrapped.
const WRAPPED: &str = "graph.a refusal for memory a road wrapped was answered as the refusal it is";

/// Counted where the columnar lanes stand aside for a transaction recording
/// what it reads.
const STOOD_ASIDE: &str = "interp.a lane that skips a node's expansion stood aside for a transaction recording its hops";

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encodes");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn empty_map() -> Pack {
    Pack::Value(Value::Map(BTreeMap::new()))
}

/// Every reply in `bytes`, as (tag, fields).
fn replies(bytes: &[u8]) -> Vec<(u8, Vec<Pack>)> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes(bytes[at..at + 2].try_into().expect("2")) as usize;
        at += 2;
        if size == 0 {
            if !payload.is_empty() {
                let mut d = Decoder::new(&payload);
                let Pack::Struct { tag, fields } = d.decode().expect("reply decodes") else {
                    panic!("reply was not a structure");
                };
                out.push((tag, fields));
                payload.clear();
            }
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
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

fn meta(fields: &[Pack]) -> &BTreeMap<String, Value> {
    let Some(Pack::Value(Value::Map(m))) = fields.first() else {
        panic!("a metadata map");
    };
    m
}

/// The FAILURE's code and message, or what came instead.
fn failure(r: &[(u8, Vec<Pack>)]) -> (String, String) {
    match r.first() {
        Some((FAILURE, fields)) => match (meta(fields).get("code"), meta(fields).get("message")) {
            (Some(Value::Str(c)), Some(Value::Str(m))) => (c.clone(), m.clone()),
            other => panic!("a FAILURE's code and message: {other:?}"),
        },
        _ => ("no FAILURE".to_string(), format!("{r:?}")),
    }
}

/// The refusal counters: the total, a full pool's, and those no share refused.
fn refusals() -> [u64; 3] {
    [
        STATEMENT_BOUND_REFUSALS.load(Ordering::SeqCst),
        POOL_FULL_REFUSALS.load(Ordering::SeqCst),
        OTHER_MEMORY_REFUSALS.load(Ordering::SeqCst),
    ]
}

/// Counted once, as one no share refused.
const COUNTED_ONCE: [u64; 3] = [1, 0, 1];

fn reruns() -> u64 {
    engram_bolt::counters::AUTOCOMMIT_RERUNS.load(Ordering::SeqCst)
}

/// How a statement over Bolt ended: its replies, the refusal counters it
/// moved, the reruns, whether its end lifted a refusal a road wrapped, and
/// whether the columnar lanes stood aside for its recording transaction.
struct Ran {
    replies: Vec<(u8, Vec<Pack>)>,
    counted: [u64; 3],
    reruns: u64,
    wrapped: bool,
    stood_aside: bool,
}

/// RUN and PULL `q` on a session of its own.
fn run(g: &Arc<Graph>, q: &str) -> Ran {
    let mut s = session(g);
    let mut bytes = msg(RUN, vec![Pack::Value(Value::Str(q.into())), empty_map(), empty_map()]);
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    bytes.extend(msg(PULL, vec![Pack::Value(Value::Map(pull))]));
    let (counted, reran) = (refusals(), reruns());
    let (answered, trace) = engram_observe::with_trace(|| replies(&s.feed(&bytes).expect("run+pull")));
    let after = refusals();
    Ran {
        replies: answered,
        counted: std::array::from_fn(|i| after[i] - counted[i]),
        reruns: reruns() - reran,
        wrapped: trace.counters().get(WRAPPED).copied().unwrap_or(0) > 0,
        stood_aside: trace.counters().get(STOOD_ASIDE).copied().unwrap_or(0) > 0,
    }
}

/// The tests of this file one at a time: they read process-wide counters
/// before and after.
fn serial() -> MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn direct(g: &Graph, q: &str) {
    run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
}

fn count(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_stmt(g, &parse_any(q).expect("parses"), BTreeMap::new()).expect("count").rows
}

/// A graph with columnar scans on, as the server has them, and three `:K`.
fn graph() -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    g.set_columnar_scans(true);
    direct(&g, "UNWIND [1, 2, 3] AS v CREATE (:K {v: v})");
    g
}

/// How many ids the `:N` nodes hold, and the fewest and most nodes holding
/// one: `[30, 1, 1]` when each batch's nodes are there once.
fn batches_written(g: &Graph) -> Vec<Vec<Value>> {
    count(g, "MATCH (n:N) WITH n.i AS i, count(*) AS c RETURN count(i) AS ids, min(c) AS fewest, max(c) AS most")
}

/// A STATEMENT WHOSE BATCHES COMMITTED AND THAT WAS THEN REFUSED FOR MEMORY
/// IS ANSWERED AS COMMITTED AND NEVER RUN AGAIN. Its thirty nodes are there
/// once; the client is told `ExecutionFailed`, that the statement took effect,
/// that its batches alone stand, and what it held; no row goes out; the
/// server runs nothing again; and the refusal is counted once. The body ran
/// on the general path: the lanes stood aside for the recording transaction,
/// and nothing came up wrapped.
#[test]
fn a_statement_whose_batches_committed_and_that_was_then_refused_for_memory_is_answered_as_committed() {
    let _serial = serial();
    let g = graph();
    let ran = run(&g, &refused_after_batches());
    assert!(
        ran.stood_aside,
        "the fixture: the columnar lanes did not stand aside for the statement's recording transaction: {:?}",
        failure(&ran.replies)
    );
    assert!(
        !ran.wrapped,
        "a refusal came up wrapped in a statement that writes, where every part runs on the general path: \
         the case this file says no known road reaches"
    );
    assert_eq!(
        batches_written(&g),
        vec![vec![Value::Int(30), Value::Int(1), Value::Int(1)]],
        "each batch's nodes are not there once ({} rerun(s))",
        ran.reruns
    );
    let (code, message) = failure(&ran.replies);
    assert_eq!(
        code, TOOK_EFFECT_CODE,
        "a statement whose batches committed was answered {code}, which a driver may run again: {message}"
    );
    assert!(
        message.starts_with(TOOK_EFFECT) && message.contains(COMMITTED) && message.contains(HELD),
        "the answer does not say the statement took effect, that its batches alone stand, and what it held: \
         {message}"
    );
    assert!(
        ran.replies.iter().all(|(t, _)| *t != RECORD),
        "a row went out of a statement that failed: {:?}",
        ran.replies
    );
    assert_eq!(ran.reruns, 0, "the server ran the statement again");
    assert_eq!(ran.counted, COUNTED_ONCE, "the refusal was not counted once, as one no share refused");
}

/// THE SAME REFUSAL WITH NOTHING TAKEN EFFECT IS ONE TO RUN AGAIN. The body
/// alone, no batches before it, a read no transaction records: it is
/// answered with the transient code and what the statement held; nothing is
/// written, nothing run again, and the refusal is counted once.
#[test]
fn the_same_refusal_with_nothing_taken_effect_is_one_to_run_again() {
    let _serial = serial();
    let g = graph();
    let ran = run(&g, REFUSED_BODY);
    assert!(
        !ran.stood_aside,
        "the fixture: the columnar lanes stood aside for the body alone, which no transaction records: {:?}",
        failure(&ran.replies)
    );
    let (code, message) = failure(&ran.replies);
    assert_eq!(code, TRANSIENT, "a refusal for memory that took no effect was answered {code}: {message}");
    assert!(message.starts_with(HELD), "the refusal does not say what the statement held: {message}");
    assert_eq!(ran.reruns, 0, "the server ran the statement again");
    assert_eq!(ran.counted, COUNTED_ONCE, "the refusal was not counted once, as one no share refused");
    assert_eq!(count(&g, "MATCH (n:N) RETURN count(n) AS n"), vec![vec![Value::Int(0)]], "a node was written");
}
