#![allow(clippy::disallowed_methods)]
//! A statement's last SUCCESS says what it changed, as Neo4j's does (ledger
//! L-2371).
//!
//! Neo4j ends a statement's stream with a SUCCESS whose `stats` map holds
//! what the statement changed: Neo4j's kebab-case keys, only the counts that
//! are not 0, and `contains-updates`; no `stats` at all where it changed
//! nothing. Its drivers read the map as `summary.counters`, and a client
//! decides by it: a delete that reports no node deleted is taken as one that
//! found nothing. engram sent no `stats`, so every delete decided that way
//! said "not found" after deleting.
//!
//! Where: the SUCCESS that ends the stream only, the PULL that drains it or
//! the DISCARD; a PULL that leaves more carries none, nor does a COMMIT or a
//! ROLLBACK; and each statement in a transaction carries its own.
//!
//! What: every case Neo4j 5.26.27 was measured answering (on a throwaway,
//! 2026-11-29: each on a database reset to empty, seeded where the case
//! says, in autocommit and in an explicit transaction, which answered alike
//! in every case), here answered the same in both modes. And an autocommit
//! write a conflict ran again is counted by the attempt that committed.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_bolt::{BoltServer, Decoder, Pack};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SUCCESS: u8 = 0x70;
const FAILURE: u8 = 0x7F;
const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const RUN: u8 = 0x10;
const BEGIN: u8 = 0x11;
const COMMIT: u8 = 0x12;
const ROLLBACK: u8 = 0x13;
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

/// The seed of every case that says it is seeded, Neo4j's run's own.
const SEED: &str = "UNWIND range(1, 3) AS i CREATE (:P {id: i, a: i, b: i})-[:R {w: i}]->(:Q {id: i}) \
                    WITH i WHERE i = 3 CREATE (:Lone {id: 3})";

type Params = fn() -> BTreeMap<String, Value>;

fn none() -> BTreeMap<String, Value> {
    BTreeMap::new()
}

fn m_a1_d2() -> BTreeMap<String, Value> {
    let m: BTreeMap<String, Value> = [("a".to_string(), Value::Int(1)), ("d".to_string(), Value::Int(2))].into();
    [("m".to_string(), Value::Map(m))].into()
}

fn id_2() -> BTreeMap<String, Value> {
    [("id".to_string(), Value::Int(2))].into()
}

fn id_42() -> BTreeMap<String, Value> {
    [("id".to_string(), Value::Int(42))].into()
}

const P0: Params = none;
const PM: Params = m_a1_d2;
const PID2: Params = id_2;
const PID42: Params = id_42;

/// Neo4j 5.26.27's answer to each case: the `stats` it sent, as `key=count`
/// in key order with `contains-updates` (true wherever a map was sent) left
/// out; empty where it sent none; `ERR` where the statement failed.
#[rustfmt::skip]
const CASES: &[(&str, &str, &str, Params, bool, &str)] = &[
    ("C01", "create, label, two props", "CREATE (n:X {a: 1, b: 2})", P0, false, "labels-added=1 nodes-created=1 properties-set=2"),
    ("C02", "create, two labels", "CREATE (n:X:Y)", P0, false, "labels-added=2 nodes-created=1"),
    ("C03", "create, no label", "CREATE (n)", P0, false, "nodes-created=1"),
    ("C04", "create a path with a rel prop", "CREATE (a:X)-[:T {w: 1}]->(b:X)", P0, false, "labels-added=2 nodes-created=2 properties-set=1 relationships-created=1"),
    ("C05", "create with a null prop", "CREATE (n:X {a: null, b: 1})", P0, false, "labels-added=1 nodes-created=1 properties-set=1"),
    ("C06", "SET the same value", "MATCH (n:P {id: 1}) SET n.a = 1", P0, true, "properties-set=1"),
    ("C07", "SET a new value", "MATCH (n:P {id: 1}) SET n.a = 99", P0, true, "properties-set=1"),
    ("C08", "SET an absent prop to null", "MATCH (n:P {id: 1}) SET n.zz = null", P0, true, ""),
    ("C09", "SET a present prop to null", "MATCH (n:P {id: 1}) SET n.a = null", P0, true, "properties-set=1"),
    ("C10", "REMOVE a present prop", "MATCH (n:P {id: 1}) REMOVE n.a", P0, true, "properties-set=1"),
    ("C11", "REMOVE an absent prop", "MATCH (n:P {id: 1}) REMOVE n.missing", P0, true, ""),
    ("C12", "SET += two, one the same", "MATCH (n:P {id: 1}) SET n += {a: 1, c: 6}", P0, true, "properties-set=2"),
    ("C13", "SET = a map (replaces id, a, b)", "MATCH (n:P {id: 1}) SET n = {c: 1}", P0, true, "properties-set=4"),
    ("C14", "SET += $param", "MATCH (n:P {id: 1}) SET n += $m", PM, true, "properties-set=2"),
    ("C15", "SET n.a = n.a", "MATCH (n:P {id: 1}) SET n.a = n.a", P0, true, "properties-set=1"),
    ("C16", "SET a list", "MATCH (n:P {id: 1}) SET n.l = [1, 2]", P0, true, "properties-set=1"),
    ("C17", "SET a present label", "MATCH (n:P {id: 1}) SET n:P", P0, true, ""),
    ("C18", "SET a new label", "MATCH (n:P {id: 1}) SET n:Z", P0, true, "labels-added=1"),
    ("C19", "REMOVE an absent label", "MATCH (n:P {id: 1}) REMOVE n:Z", P0, true, ""),
    ("C20", "REMOVE a present label", "MATCH (n:P {id: 1}) REMOVE n:P", P0, true, "labels-removed=1"),
    ("C21", "SET a rel prop", "MATCH (:P {id: 2})-[r:R]->() SET r.w = 7", P0, true, "properties-set=1"),
    ("C22", "MERGE that matches", "MERGE (n:P {id: 1})", P0, true, ""),
    ("C23", "MERGE that creates", "MERGE (n:P {id: 9})", P0, true, "labels-added=1 nodes-created=1 properties-set=1"),
    ("C24", "MERGE ON MATCH SET", "MERGE (n:P {id: 1}) ON MATCH SET n.seen = 1", P0, true, "properties-set=1"),
    ("C25", "MERGE ON CREATE SET (creates)", "MERGE (n:P {id: 9}) ON CREATE SET n.c = 1 ON MATCH SET n.m = 1", P0, true, "labels-added=1 nodes-created=1 properties-set=2"),
    ("C26", "MERGE a rel that exists", "MATCH (a:P {id: 1}), (b:Q {id: 1}) MERGE (a)-[:R]->(b)", P0, true, ""),
    ("C27", "MERGE a new rel", "MATCH (a:P {id: 1}), (b:Q {id: 2}) MERGE (a)-[:T]->(b)", P0, true, "relationships-created=1"),
    ("C28", "UNWIND MERGE, two of three new", "UNWIND [1, 2, 3] AS i MERGE (:M {k: i % 2})", P0, false, "labels-added=2 nodes-created=2 properties-set=2"),
    ("C29", "DETACH DELETE a node with a rel", "MATCH (n:P {id: 1}) DETACH DELETE n", P0, true, "nodes-deleted=1 relationships-deleted=1"),
    ("C30", "DELETE a lone node", "MATCH (n:Lone) DELETE n", P0, true, "nodes-deleted=1"),
    ("C31", "DELETE a rel", "MATCH (:P {id: 2})-[r:R]->() DELETE r", P0, true, "relationships-deleted=1"),
    ("C32", "DETACH DELETE nothing", "MATCH (n:Nothing) DETACH DELETE n", P0, true, ""),
    ("C33", "DETACH DELETE ... RETURN count", "MATCH (n:P {id: 1}) DETACH DELETE n RETURN count(*) AS c", P0, true, "nodes-deleted=1 relationships-deleted=1"),
    ("C34", "create then delete", "CREATE (n:X) WITH n DELETE n", P0, false, "labels-added=1 nodes-created=1 nodes-deleted=1"),
    ("C35", "a delete by id, detached", "MATCH (p:P {id: $id}) DETACH DELETE p", PID2, true, "nodes-deleted=1 relationships-deleted=1"),
    ("C36", "the same, missing id", "MATCH (p:P {id: $id}) DETACH DELETE p", PID42, true, ""),
    ("C37", "FOREACH create", "FOREACH (i IN [1, 2] | CREATE (:F {i: i}))", P0, false, "labels-added=2 nodes-created=2 properties-set=2"),
    ("C38", "CALL subquery create", "CALL { CREATE (:S {a: 1}) } RETURN 1 AS one", P0, false, "labels-added=1 nodes-created=1 properties-set=1"),
    ("C39", "a read", "MATCH (n:P) RETURN count(n) AS c", P0, true, ""),
    ("C40", "RETURN 1", "RETURN 1 AS one", P0, false, ""),
    ("C41", "EXPLAIN a create", "EXPLAIN CREATE (:X)", P0, false, ""),
    ("C42", "PROFILE a create", "PROFILE CREATE (:X)", P0, false, "labels-added=1 nodes-created=1"),
    ("C43", "CREATE INDEX", "CREATE INDEX i_x IF NOT EXISTS FOR (n:X) ON (n.a)", P0, false, "indexes-added=1"),
    ("C44", "CREATE CONSTRAINT", "CREATE CONSTRAINT c_x IF NOT EXISTS FOR (n:X) REQUIRE n.k IS UNIQUE", P0, false, "constraints-added=1"),
    ("C45", "a write that fails part way", "UNWIND [1, 0] AS d CREATE (:X {v: 1 / d})", P0, false, "ERR"),
];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encodes");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(m: BTreeMap<String, Value>) -> Pack {
    Pack::Value(Value::Map(m))
}

fn n(k: i64) -> Pack {
    map([("n".to_string(), Value::Int(k))].into())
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

fn graph(seeded: bool) -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    if seeded {
        run_stmt(&g, &parse_any(SEED).expect("parses"), BTreeMap::new()).expect("seed");
    }
    g
}

fn session(g: &Arc<Graph>) -> BoltServer {
    let mut s = BoltServer::shared(Arc::clone(g));
    s.feed(&DRIVER_HANDSHAKE).expect("handshake");
    s.feed(&PICK_6_0).expect("pick");
    for tag in [HELLO, LOGON] {
        let r = replies(&s.feed(&msg(tag, vec![map(BTreeMap::new())])).expect("feed"));
        assert_eq!(r.first().map(|r| r.0), Some(SUCCESS), "{tag:#x} succeeds");
    }
    s
}

/// The one reply to `tag` with `fields`, its last where there are several.
fn ask(s: &mut BoltServer, tag: u8, fields: Vec<Pack>) -> (u8, BTreeMap<String, Value>) {
    replies(&s.feed(&msg(tag, fields)).expect("feed")).into_iter().last().expect("answered")
}

fn run(s: &mut BoltServer, q: &str, params: BTreeMap<String, Value>) -> (u8, BTreeMap<String, Value>) {
    ask(s, RUN, vec![Pack::Value(Value::Str(q.into())), map(params), map(BTreeMap::new())])
}

/// What a SUCCESS's `stats` says, as the cases write Neo4j's: `key=count` in
/// key order, `contains-updates` held to be true and left out; empty where
/// there is none.
fn said(meta: &BTreeMap<String, Value>) -> String {
    let Some(stats) = meta.get("stats") else {
        return String::new();
    };
    let Value::Map(stats) = stats else {
        panic!("`stats` is not a map: {meta:?}");
    };
    assert_eq!(stats.get("contains-updates"), Some(&Value::Bool(true)), "a map is sent only with an update: {stats:?}");
    let said: Vec<String> = stats
        .iter()
        .filter(|(k, _)| *k != "contains-updates")
        .map(|(k, v)| match v {
            Value::Int(c) if *c > 0 => format!("{k}={c}"),
            other => panic!("`{k}` is {other:?}: only counts that are not 0 are sent"),
        })
        .collect();
    assert!(!said.is_empty(), "a map with no count: {stats:?}");
    said.join(" ")
}

/// `q` run whole in `s`, in a transaction of its own (`explicit`) or as an
/// autocommit statement: what its last SUCCESS said, or `ERR`.
fn answered(s: &mut BoltServer, q: &str, params: BTreeMap<String, Value>, explicit: bool) -> String {
    if explicit {
        assert_eq!(ask(s, BEGIN, vec![map(BTreeMap::new())]).0, SUCCESS, "BEGIN");
    }
    let (tag, meta) = run(s, q, params);
    if tag == FAILURE {
        return "ERR".into();
    }
    assert_eq!(tag, SUCCESS, "`{q}` answered with {tag:#x}");
    assert!(!meta.contains_key("stats"), "RUN's own SUCCESS carries none: {meta:?}");
    let (tag, meta) = ask(s, PULL, vec![n(-1)]);
    if tag == FAILURE {
        return "ERR".into();
    }
    let said = said(&meta);
    if explicit {
        let (tag, meta) = ask(s, COMMIT, Vec::new());
        assert_eq!(tag, SUCCESS, "`{q}`'s COMMIT");
        assert!(!meta.contains_key("stats"), "a COMMIT carries none: {meta:?}");
    }
    said
}

#[test]
fn every_case_neo4j_answered_is_answered_as_it_was_in_autocommit_and_in_a_transaction() {
    let mut wrong = Vec::new();
    for (case, what, q, params, seeded, neo4j) in CASES {
        for explicit in [false, true] {
            let g = graph(*seeded);
            let mut s = session(&g);
            let engram = answered(&mut s, q, params(), explicit);
            if engram != *neo4j {
                let mode = if explicit { "explicit" } else { "autocommit" };
                wrong.push(format!("{case} ({what}) [{mode}] `{q}`: Neo4j `{neo4j}`, engram `{engram}`"));
            }
        }
    }
    assert!(wrong.is_empty(), "{} of {} answered otherwise:\n{}", wrong.len(), CASES.len() * 2, wrong.join("\n"));
}

#[test]
fn a_pull_that_leaves_more_carries_none_and_the_pull_that_ends_the_stream_carries_them() {
    let g = graph(false);
    let mut s = session(&g);
    assert_eq!(run(&mut s, "UNWIND [1, 2] AS i CREATE (:X {i: i}) RETURN i", BTreeMap::new()).0, SUCCESS);
    let (tag, meta) = ask(&mut s, PULL, vec![n(1)]);
    assert_eq!(tag, SUCCESS);
    assert_eq!(meta.get("has_more"), Some(&Value::Bool(true)), "the premise: a record is left: {meta:?}");
    assert!(!meta.contains_key("stats"), "a PULL that leaves more carries none: {meta:?}");
    let (_, meta) = ask(&mut s, PULL, vec![n(-1)]);
    assert_eq!(said(&meta), "labels-added=2 nodes-created=2 properties-set=2");
}

#[test]
fn a_discard_that_ends_the_stream_carries_them() {
    let g = graph(false);
    let mut s = session(&g);
    assert_eq!(run(&mut s, "CREATE (:X {a: 1}) RETURN 1 AS one", BTreeMap::new()).0, SUCCESS);
    let (tag, meta) = ask(&mut s, DISCARD, vec![n(-1)]);
    assert_eq!(tag, SUCCESS);
    assert_eq!(said(&meta), "labels-added=1 nodes-created=1 properties-set=1");
}

#[test]
fn each_statement_of_a_transaction_carries_its_own_and_its_commit_or_rollback_none() {
    let g = graph(false);
    let mut s = session(&g);
    assert_eq!(ask(&mut s, BEGIN, vec![map(BTreeMap::new())]).0, SUCCESS);
    assert_eq!(run(&mut s, "CREATE (:X)", BTreeMap::new()).0, SUCCESS);
    assert_eq!(said(&ask(&mut s, PULL, vec![n(-1)]).1), "labels-added=1 nodes-created=1");
    assert_eq!(run(&mut s, "MATCH (n:X) SET n.a = 1", BTreeMap::new()).0, SUCCESS);
    assert_eq!(said(&ask(&mut s, PULL, vec![n(-1)]).1), "properties-set=1", "the second statement's own");
    let (tag, meta) = ask(&mut s, COMMIT, Vec::new());
    assert_eq!(tag, SUCCESS);
    assert!(!meta.contains_key("stats"), "a COMMIT carries none: {meta:?}");
    assert_eq!(ask(&mut s, BEGIN, vec![map(BTreeMap::new())]).0, SUCCESS);
    assert_eq!(run(&mut s, "CREATE (:Y)", BTreeMap::new()).0, SUCCESS);
    assert_eq!(
        said(&ask(&mut s, PULL, vec![n(-1)]).1),
        "labels-added=1 nodes-created=1",
        "counted at its PULL, though its transaction rolls back"
    );
    let (tag, meta) = ask(&mut s, ROLLBACK, Vec::new());
    assert_eq!(tag, SUCCESS);
    assert!(!meta.contains_key("stats"), "a ROLLBACK carries none: {meta:?}");
    // An EXPLAIN runs nothing, and its stream says nothing changed.
    assert_eq!(run(&mut s, "EXPLAIN CREATE (:Z)", BTreeMap::new()).0, SUCCESS);
    assert_eq!(said(&ask(&mut s, PULL, vec![n(-1)]).1), "");
}

/// Between the MERGE's empty match and its create, another thread commits
/// the node (the MERGE race hook, as in
/// `a_conflict_rerun_is_timed_as_two_commit_attempts`), and precision locking
/// makes the MERGE's commit conflict. The first attempt created a node and
/// set two properties; the re-run matches it and sets one, and only the
/// re-run committed.
#[test]
fn an_autocommit_write_a_conflict_ran_again_is_counted_by_the_attempt_that_committed() {
    let g = graph(false);
    // The label and property minted, so the MERGE's predicate can register.
    run_stmt(&g, &parse_any("CREATE (:P {k: 0})").expect("parses"), BTreeMap::new()).expect("seed");
    g.set_precision_locking(true);
    let mut s = session(&g);
    let other = Arc::clone(&g);
    g.set_merge_race_hook_for_test(Some(Arc::new(move |_: &Graph| {
        let other = Arc::clone(&other);
        std::thread::scope(|sc| {
            sc.spawn(move || {
                let stmt = parse_any("CREATE (:P {k: 1})").expect("parses");
                run_stmt(&other, &stmt, BTreeMap::new()).expect("the competitor commits");
            });
        });
    })));
    let (r, trace) = engram_observe::with_trace(|| {
        answered(&mut s, "MERGE (n:P {k: 1}) ON CREATE SET n.seen = 0 ON MATCH SET n.seen = 1", BTreeMap::new(), false)
    });
    assert!(
        trace.counters().get("bolt.autocommit statements re-run on conflict").copied().unwrap_or(0) >= 1,
        "the premise: the statement ran again: {:?}",
        trace.counters()
    );
    assert_eq!(r, "properties-set=1", "the re-run's match and its one SET, and nothing of the attempt that lost");
}
