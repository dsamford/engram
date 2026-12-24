#![allow(clippy::disallowed_methods)]
//! A statement's server time reaches its client as Neo4j's does (ledger
//! L-2369).
//!
//! Neo4j answers a RUN with `t_first` (the driver's `resultAvailableAfter`)
//! and ends its stream with `t_last` (`resultConsumedAfter`): its own clock,
//! in whole milliseconds. engram sent `t_first` 0 and no `t_last`, so a
//! harness reading both engines' summaries had only Neo4j's. Now `t_first` is
//! the time from the RUN's handler entry to its result being ready (engram runs
//! a statement whole before it answers), less an autocommit write's commit,
//! which Neo4j 5.26.27 leaves out of both its times; and `t_last` the time from
//! that answer to the PULL or DISCARD that ends the stream.
//!
//! The times are made known: a commit held at its record for a known pause,
//! and a PULL sent a known while after its RUN was answered.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use engram_bolt::{BoltServer, Decoder, Pack};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SUCCESS: u8 = 0x70;
const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const DISCARD: u8 = 0x2F;

/// The 6.x driver's handshake: manifest v1, then the pick of 6.0.
const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, // magic
    0x00, 0x00, 0x01, 0xFF, // manifest v1
    0x00, 0x08, 0x08, 0x05, // 5.8 back to 5.0
    0x00, 0x02, 0x04, 0x04, // 4.4 back to 4.2
    0x00, 0x00, 0x00, 0x03, // 3.0
];
const PICK_6_0: [u8; 5] = [0x00, 0x00, 0x00, 0x06, 0x00];

/// How long a commit is held at its record, and how long a PULL waits after
/// its RUN's answer.
const COMMIT_PAUSE: Duration = Duration::from_millis(200);
const PULL_PAUSE: Duration = Duration::from_millis(30);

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

fn n_all() -> Pack {
    let mut m = BTreeMap::new();
    m.insert("n".to_string(), Value::Int(-1));
    Pack::Value(Value::Map(m))
}

/// Every reply in `bytes`: its tag, and its metadata when it is a SUCCESS.
fn replies(bytes: &[u8]) -> Vec<(u8, BTreeMap<String, Value>)> {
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
                let meta = match (tag, fields.into_iter().next().map(Pack::into_value)) {
                    (SUCCESS, Some(Ok(Value::Map(m)))) => m,
                    _ => BTreeMap::new(),
                };
                out.push((tag, meta));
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
        assert_eq!(r.first().map(|r| r.0), Some(SUCCESS), "{tag:#x} succeeds");
    }
    s
}

/// The RUN of `q`, answered: its SUCCESS's metadata.
fn run(s: &mut BoltServer, q: &str) -> BTreeMap<String, Value> {
    let r = replies(&s.feed(&msg(RUN, vec![Pack::Value(Value::Str(q.into())), empty_map(), empty_map()])).expect("run"));
    let (tag, meta) = r.into_iter().next().expect("RUN answered");
    assert_eq!(tag, SUCCESS, "`{q}` answered with {tag:#x}");
    meta
}

/// The SUCCESS that ends the stream, after `tag` (PULL or DISCARD) of every record.
fn end(s: &mut BoltServer, tag: u8) -> BTreeMap<String, Value> {
    let r = replies(&s.feed(&msg(tag, vec![n_all()])).expect("end"));
    let (last, meta) = r.into_iter().last().expect("answered");
    assert_eq!(last, SUCCESS, "{tag:#x} ended with {last:#x}");
    meta
}

fn ms(meta: &BTreeMap<String, Value>, key: &str) -> i64 {
    match meta.get(key) {
        Some(Value::Int(v)) => *v,
        other => panic!("`{key}` is not an integer: {other:?} in {meta:?}"),
    }
}

/// The handler's clock, as the server registers its own: monotonic
/// microseconds.
fn clock() {
    static START: OnceLock<Instant> = OnceLock::new();
    let start = *START.get_or_init(Instant::now);
    engram_bolt::set_elapsed_probe(Box::new(move || u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)));
}

fn graph() -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    run_stmt(&g, &parse_any("CREATE (:P {k: 0})").expect("parses"), BTreeMap::new()).expect("seed");
    g
}

#[test]
fn an_autocommit_writes_t_first_leaves_out_its_commit_as_neo4js_does() {
    clock();
    let g = graph();
    let mut s = session(&g);
    s.drain_statement_timings().for_each(drop);
    g.set_commit_record_hook_for_test(Some(Arc::new(|_: &Graph| std::thread::sleep(COMMIT_PAUSE))));
    let meta = run(&mut s, "CREATE (:P {k: 1})");
    g.set_commit_record_hook_for_test(None);
    // The pause was its commit's: the statement's own timing says so.
    let timings: Vec<_> = s.drain_statement_timings().collect();
    assert_eq!(timings.len(), 1, "one statement, one timing: {timings:?}");
    assert!(
        timings[0].commit_us >= COMMIT_PAUSE.as_micros() as u64,
        "the commit was held {COMMIT_PAUSE:?}: {timings:?}"
    );
    let t_first = ms(&meta, "t_first");
    assert!(
        t_first < COMMIT_PAUSE.as_millis() as i64,
        "a write whose commit was held {COMMIT_PAUSE:?} answered t_first {t_first} ms: the commit is in it"
    );
    // Its stream's end carries t_last, as Neo4j's does.
    let meta = end(&mut s, PULL);
    assert!(ms(&meta, "t_last") >= 0, "PULL's end carries t_last: {meta:?}");
}

#[test]
fn t_last_runs_from_the_runs_answer_to_the_pull_or_discard_that_ends_it() {
    clock();
    let g = graph();
    let mut s = session(&g);
    for tag in [PULL, DISCARD] {
        run(&mut s, "MATCH (n:P) RETURN n.k AS k");
        std::thread::sleep(PULL_PAUSE);
        let meta = end(&mut s, tag);
        let t_last = ms(&meta, "t_last");
        assert!(
            t_last >= PULL_PAUSE.as_millis() as i64,
            "{tag:#x} sent {PULL_PAUSE:?} after its RUN was answered ended with t_last {t_last} ms"
        );
        assert!(!meta.contains_key("has_more"), "the stream ended: {meta:?}");
    }
}

#[test]
fn a_stream_that_is_not_ended_carries_no_t_last() {
    clock();
    let g = graph();
    let mut s = session(&g);
    run(&mut s, "UNWIND range(1, 3) AS i RETURN i");
    let mut one = BTreeMap::new();
    one.insert("n".to_string(), Value::Int(1));
    let r = replies(&s.feed(&msg(PULL, vec![Pack::Value(Value::Map(one))])).expect("pull 1"));
    let (_, meta) = r.into_iter().last().expect("answered");
    assert_eq!(meta.get("has_more"), Some(&Value::Bool(true)), "more to come: {meta:?}");
    assert!(!meta.contains_key("t_last"), "t_last comes only with the stream's end: {meta:?}");
    let meta = end(&mut s, PULL);
    assert!(meta.contains_key("t_last"), "the end carries it: {meta:?}");
}
