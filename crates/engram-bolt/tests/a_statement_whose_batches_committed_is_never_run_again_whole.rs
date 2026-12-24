#![allow(clippy::disallowed_methods)]
//! A STATEMENT WHOSE BATCHES COMMITTED IS NEVER RUN AGAIN WHOLE (ledger L-2640).
//!
//! `CALL { … } IN TRANSACTIONS` commits its batches as the statement runs, and
//! a clause after it that writes does so in the transaction that follows the
//! last batch, which the statement's own commit publishes. When that commit
//! lost a race, the server ran the whole statement again, as it runs one that
//! published nothing, and every batch was written again. Now the lost race is
//! the answer, and the statement is answered as one that took effect:
//! `Neo.ClientError.Statement.ExecutionFailed`, saying its writes were
//! committed, which no driver runs again. Its batches stand once.
//!
//! The lost race is made deterministic with the MERGE race hook: the clause
//! after the CALL merges a node, and between its empty match and its create
//! another thread commits that node. Precision locking is on, as the server
//! has it, so the statement's commit sees a node its MERGE's predicate
//! matches, committed after its transaction began, and loses.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use engram_bolt::{BoltServer, Decoder, Pack};
use engram_cypher::{Value, parse_any};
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

/// Thirty rows in batches of ten, each row a node of its own, and after the
/// CALL a MERGE that writes.
const WRITES_AFTER: &str = "UNWIND range(1, 30) AS i CALL { WITH i CREATE (:N {i: i}) } IN TRANSACTIONS OF 10 ROWS \
                            WITH count(*) AS c MERGE (p:P {k: 1}) SET p.c = c";

/// The same batches, and nothing after the CALL that writes.
const READS_AFTER: &str =
    "UNWIND range(1, 30) AS i CALL { WITH i CREATE (:N {i: i}) } IN TRANSACTIONS OF 10 ROWS RETURN count(*) AS c";

/// What a statement refused once it took effect is answered with.
const TOOK_EFFECT_CODE: &str = "Neo.ClientError.Statement.ExecutionFailed";
const TOOK_EFFECT: &str = "the statement was refused once it had taken effect:";
const COMMITTED: &str = "its writes were committed before it was refused";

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

/// RUN and PULL `q`, every reply.
fn run(s: &mut BoltServer, q: &str) -> Vec<(u8, Vec<Pack>)> {
    let mut bytes = msg(RUN, vec![Pack::Value(Value::Str(q.into())), empty_map(), empty_map()]);
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    bytes.extend(msg(PULL, vec![Pack::Value(Value::Map(pull))]));
    replies(&s.feed(&bytes).expect("run+pull"))
}

fn meta(fields: &[Pack]) -> &BTreeMap<String, Value> {
    let Some(Pack::Value(Value::Map(m))) = fields.first() else {
        panic!("a metadata map");
    };
    m
}

/// The rows a reply list carries, in order.
fn rows(r: &[(u8, Vec<Pack>)]) -> Vec<Vec<Value>> {
    r.iter()
        .filter(|(t, _)| *t == RECORD)
        .map(|(_, fields)| match fields.first() {
            Some(Pack::Value(Value::List(row))) => row.to_vec(),
            other => panic!("a record row: {other:?}"),
        })
        .collect()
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

/// A graph as the server serves one, precision locking on, with the merged
/// label and its property already named: the node the race hook commits
/// mints nothing.
fn graph() -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    g.set_precision_locking(true);
    direct(&g, "CREATE (:P {k: 0})");
    g
}

/// The tests of this file one at a time: they read the server's counters
/// before and after, and set a hook a statement of another would meet.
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

/// How many ids the `:N` nodes hold, and the fewest and most nodes holding
/// one: `[30, 1, 1]` when each batch's nodes are there once.
fn batches_written(g: &Graph) -> Vec<Vec<Value>> {
    count(g, "MATCH (n:N) WITH n.i AS i, count(*) AS c RETURN count(i) AS ids, min(c) AS fewest, max(c) AS most")
}

fn once() -> Vec<Vec<Value>> {
    vec![vec![Value::Int(30), Value::Int(1), Value::Int(1)]]
}

/// Arm the MERGE race hook once: inside the next MERGE that finds nothing,
/// another thread commits `(:P {k: 1})`, the node it was about to create.
fn commit_the_merged_node(g: &Arc<Graph>, fired: Arc<AtomicU64>) {
    let other = Arc::clone(g);
    g.set_merge_race_hook_for_test(Some(Arc::new(move |_: &Graph| {
        fired.fetch_add(1, Ordering::SeqCst);
        let other = Arc::clone(&other);
        std::thread::scope(|sc| {
            sc.spawn(move || direct(&other, "CREATE (:P {k: 1})"));
        });
    })));
}

fn reruns() -> u64 {
    engram_bolt::counters::AUTOCOMMIT_RERUNS.load(Ordering::SeqCst)
}

/// A STATEMENT WHOSE LAST COMMIT LOSES AFTER ITS BATCHES COMMITTED IS
/// ANSWERED AS COMMITTED, AND ITS BATCHES STAND ONCE. Thirty rows in three
/// batches commit; the MERGE after the CALL finds nothing, another session
/// commits its node there, and the statement's commit loses the race. The
/// server does not run it again: each of the thirty nodes is there once, the
/// client is told `ExecutionFailed`, that the statement took effect and its
/// writes were committed, and the MERGE's node is the other session's alone.
#[test]
fn a_statement_whose_last_commit_loses_after_its_batches_committed_is_answered_as_committed_and_never_run_again() {
    let _serial = serial();
    let g = graph();
    let mut s = session(&g);
    let fired = Arc::new(AtomicU64::new(0));
    commit_the_merged_node(&g, Arc::clone(&fired));
    let before = reruns();
    let r = run(&mut s, WRITES_AFTER);
    g.set_merge_race_hook_for_test(None);
    let ran_again = reruns() - before;
    assert_eq!(fired.load(Ordering::SeqCst), 1, "the fixture: the other session's commit never landed");
    assert_eq!(
        batches_written(&g),
        once(),
        "each batch's nodes are not there once: the statement was run again whole after its batches committed \
         ({ran_again} rerun(s))"
    );
    let (code, message) = failure(&r);
    assert_eq!(code, TOOK_EFFECT_CODE, "the statement whose batches committed was answered {code}: {message}");
    assert!(
        message.starts_with(TOOK_EFFECT) && message.contains(COMMITTED),
        "the answer does not say the statement took effect and its writes were committed: {message}"
    );
    assert!(rows(&r).is_empty(), "a row went out of a statement that failed: {r:?}");
    assert_eq!(ran_again, 0, "the server ran the statement again");
    assert_eq!(
        count(&g, "MATCH (p:P {k: 1}) RETURN count(p) AS n, count(p.c) AS written"),
        vec![vec![Value::Int(1), Value::Int(0)]],
        "the MERGE's node is not the other session's alone, untouched by the statement whose commit lost"
    );
}

/// A STATEMENT WHOSE LAST COMMIT WINS IS UNCHANGED. The same statement with no
/// other session: answered, its thirty nodes there once, the MERGE's node made
/// and set to the thirty rows, and nothing run again.
#[test]
fn a_statement_whose_last_commit_wins_after_its_batches_is_answered_as_before() {
    let _serial = serial();
    let g = graph();
    let mut s = session(&g);
    let before = reruns();
    let r = run(&mut s, WRITES_AFTER);
    assert_eq!(r.last().map(|(t, _)| *t), Some(SUCCESS), "the statement was not answered: {:?}", failure(&r));
    assert_eq!(reruns() - before, 0, "the statement was run again");
    assert_eq!(batches_written(&g), once(), "each batch's nodes are not there once");
    assert_eq!(
        count(&g, "MATCH (p:P {k: 1}) RETURN count(p) AS n, collect(p.c) AS c"),
        vec![vec![Value::Int(1), Value::List(vec![Value::Int(30)].into())]],
        "the MERGE after the CALL did not write once"
    );
}

/// A STATEMENT THAT WRITES NOTHING AFTER ITS BATCHES IS UNCHANGED. Its last
/// commit holds no write, and a commit that wrote nothing never loses: it is
/// answered its row, its thirty nodes there once.
#[test]
fn a_statement_that_writes_nothing_after_its_batches_is_answered_as_before() {
    let _serial = serial();
    let g = graph();
    let mut s = session(&g);
    let before = reruns();
    let r = run(&mut s, READS_AFTER);
    assert_eq!(r.last().map(|(t, _)| *t), Some(SUCCESS), "the statement was not answered: {:?}", failure(&r));
    assert_eq!(rows(&r), vec![vec![Value::Int(30)]], "the statement's row");
    assert_eq!(reruns() - before, 0, "the statement was run again");
    assert_eq!(batches_written(&g), once(), "each batch's nodes are not there once");
}

/// A STATEMENT THAT PUBLISHED NOTHING IS STILL RUN AGAIN WHEN ITS COMMIT
/// LOSES. A MERGE alone, whose node another session commits between its empty
/// match and its create: its commit loses, the server runs it again, and the
/// rerun matches the other session's node and sets it. One node, set, and one
/// rerun counted.
#[test]
fn a_statement_whose_commit_loses_and_that_published_nothing_is_still_run_again() {
    let _serial = serial();
    let g = graph();
    let mut s = session(&g);
    let fired = Arc::new(AtomicU64::new(0));
    commit_the_merged_node(&g, Arc::clone(&fired));
    let before = reruns();
    let r = run(&mut s, "MERGE (p:P {k: 1}) SET p.c = 7");
    g.set_merge_race_hook_for_test(None);
    assert_eq!(fired.load(Ordering::SeqCst), 1, "the fixture: the other session's commit never landed");
    assert_eq!(r.last().map(|(t, _)| *t), Some(SUCCESS), "the statement was not answered: {:?}", failure(&r));
    assert_eq!(reruns() - before, 1, "the statement whose commit lost was not run again once");
    assert_eq!(
        count(&g, "MATCH (p:P {k: 1}) RETURN count(p) AS n, collect(p.c) AS c"),
        vec![vec![Value::Int(1), Value::List(vec![Value::Int(7)].into())]],
        "the rerun did not set the one node"
    );
}
