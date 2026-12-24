#![allow(clippy::disallowed_methods)]
//! A statement's commit is timed over every attempt (ledger L-2189).
//!
//! The handler times each statement's parse, execute and commit
//! (`engram_bolt::StatementTiming`), which the server's slow-statement line
//! prints as they are, attempts included. A serialisable autocommit write
//! whose commit loses a conflict re-runs: its commit phase must cover both
//! attempts and count two, or a conflict storm would read as evaluation.
//!
//! The conflict is made deterministic with the MERGE race hook, as in
//! `a_broken_constraint_or_an_outlasted_rerun_carries_neo4js_code`: between
//! the MERGE's empty match and its create, another thread commits the node,
//! and precision locking makes the MERGE's commit conflict. The re-run
//! matches the node and sets a property, and its commit — the next to
//! publish — is held at its record for a known pause.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use engram_bolt::{BoltServer, Decoder, Pack, StatementTiming};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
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

/// How long the re-run's commit is held at its record.
const PAUSE: Duration = Duration::from_millis(50);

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

/// Every reply in `bytes`, by its tag.
fn replies(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes(bytes[at..at + 2].try_into().expect("2")) as usize;
        at += 2;
        if size == 0 {
            if !payload.is_empty() {
                let mut d = Decoder::new(&payload);
                let Pack::Struct { tag, .. } = d.decode().expect("reply decodes") else {
                    panic!("reply was not a structure");
                };
                out.push(tag);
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
        assert_eq!(r.first(), Some(&SUCCESS), "{tag:#x} succeeds");
    }
    s
}

/// RUN and PULL `q`; every reply a success or a record.
fn run(s: &mut BoltServer, q: &str) {
    let mut bytes = msg(RUN, vec![Pack::Value(Value::Str(q.into())), empty_map(), empty_map()]);
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    bytes.extend(msg(PULL, vec![Pack::Value(Value::Map(pull))]));
    let r = replies(&s.feed(&bytes).expect("run+pull"));
    assert!(r.iter().all(|t| *t == SUCCESS || *t == RECORD), "`{q}` answered {r:?}");
}

/// The handler's clock, as the server registers its own: monotonic
/// microseconds.
fn clock() {
    static START: OnceLock<Instant> = OnceLock::new();
    let start = *START.get_or_init(Instant::now);
    engram_bolt::set_elapsed_probe(Box::new(move || u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)));
}

#[test]
fn a_conflict_rerun_is_timed_as_two_commit_attempts_with_the_commit_phase_covering_both() {
    clock();
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    // The label and property minted, so the MERGE's predicate can register.
    run_stmt(&g, &parse_any("CREATE (:P {k: 0})").expect("parses"), BTreeMap::new()).expect("seed");
    g.set_precision_locking(true);
    let mut s = session(&g);
    s.drain_statement_timings().for_each(drop);

    // Between the MERGE's empty match and its create, another thread commits
    // the node; then the re-run's commit, the next to publish, is held.
    let (other, armed) = (Arc::clone(&g), Arc::clone(&g));
    g.set_merge_race_hook_for_test(Some(Arc::new(move |_: &Graph| {
        let other = Arc::clone(&other);
        std::thread::scope(|sc| {
            sc.spawn(move || {
                let stmt = parse_any("CREATE (:P {k: 1})").expect("parses");
                run_stmt(&other, &stmt, BTreeMap::new()).expect("the competitor commits");
            });
        });
        armed.set_commit_record_hook_for_test(Some(Arc::new(|_: &Graph| std::thread::sleep(PAUSE))));
    })));
    run(&mut s, "MERGE (n:P {k: 1}) ON CREATE SET n.seen = 0 ON MATCH SET n.seen = 1");
    g.set_commit_record_hook_for_test(None);

    let timings: Vec<StatementTiming> = s.drain_statement_timings().collect();
    assert_eq!(timings.len(), 1, "one statement, one timing: {timings:?}");
    let t = &timings[0];
    assert!(t.write, "a MERGE is timed as a write: {t:?}");
    assert_eq!(t.attempts, 2, "the conflict's attempt and the re-run's: {t:?}");
    assert!(
        t.commit_us >= u64::try_from(PAUSE.as_micros()).expect("fits"),
        "the commit phase covers the re-run's commit, held {PAUSE:?}: {t:?}"
    );
    assert!(t.execute_us < t.commit_us, "the held commit is not counted as evaluation: {t:?}");
    assert_eq!((t.realm, t.namespace), (1, 1));
    assert!(t.statement.is_none(), "no slow budget was set, so no text is kept: {t:?}");

    // The re-run converged on the competitor's node.
    let count = run_stmt(&g, &parse_any("MATCH (n:P {k: 1}) RETURN n.seen AS s").expect("parses"), BTreeMap::new())
        .expect("count")
        .rows;
    assert_eq!(count, vec![vec![Value::Int(1)]], "one node, matched and set on the re-run");
}

/// A statement whose handler alone takes the slow budget the server set keeps
/// its text for the server to name by its shape; one under it keeps none.
#[test]
fn only_a_statement_past_the_budget_keeps_its_text_for_the_slow_line() {
    clock();
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let mut s = session(&g);
    s.set_slow_budget_us(Some(0));
    run(&mut s, "CREATE (:Q {k: 1})");
    let t: Vec<StatementTiming> = s.drain_statement_timings().collect();
    assert_eq!(t[0].statement.as_deref(), Some("CREATE (:Q {k: 1})"), "a statement past a budget of 0");
    s.set_slow_budget_us(Some(u64::MAX));
    run(&mut s, "CREATE (:Q {k: 2})");
    assert!(first(&mut s).statement.is_none(), "one under its budget keeps none");
    s.set_slow_budget_us(None);
    run(&mut s, "CREATE (:Q {k: 3})");
    assert!(first(&mut s).statement.is_none(), "no budget keeps none");
}

/// Each statement is timed under its shape's digest, the slow line's, and
/// carries its shape's text the first time its connection runs that text,
/// so the server can name each shape it reports (ledger L-2353).
#[test]
fn a_statement_is_timed_under_its_shape_and_carries_its_text_once() {
    clock();
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let mut s = session(&g);
    s.drain_statement_timings().for_each(drop);
    let q = "MATCH (n:S {k: 1}) RETURN n.k";
    let digest = u64::from_be_bytes(engram_bolt::statement_digest(q)[..8].try_into().expect("8 bytes"));
    run(&mut s, q);
    let t = first(&mut s);
    assert_eq!(t.shape, digest, "the slow line's digest: {t:?}");
    assert_eq!(t.shape_text.as_deref(), Some(engram_bolt::statement_shape(q).as_str()), "its shape, the first time: {t:?}");
    run(&mut s, q);
    let again = first(&mut s);
    assert_eq!((again.shape, again.shape_text.as_deref()), (digest, None), "the same text again: {again:?}");
    run(&mut s, "MATCH (n:S {k: 2}) RETURN n.k");
    let other = first(&mut s);
    assert_eq!(other.shape, digest, "another literal is the same shape: {other:?}");
}

/// The first statement the last feed timed.
fn first(s: &mut BoltServer) -> StatementTiming {
    s.drain_statement_timings().next().expect("the feed timed a statement")
}

/// A drain leaves nothing for the next feed: each feed's timings are its
/// own, though the list behind them is kept.
#[test]
fn a_drained_feed_leaves_nothing_to_the_next() {
    clock();
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let mut s = session(&g);
    s.drain_statement_timings().for_each(drop);
    run(&mut s, "CREATE (:R {k: 1})");
    assert_eq!(s.drain_statement_timings().count(), 1, "the RUN's statement");
    assert_eq!(s.drain_statement_timings().count(), 0, "drained, nothing is left");
    run(&mut s, "MATCH (n:R) RETURN n.k");
    let t: Vec<StatementTiming> = s.drain_statement_timings().collect();
    assert_eq!(t.len(), 1, "the next feed's alone: {t:?}");
    assert!(!t[0].write, "a read: {t:?}");
}
