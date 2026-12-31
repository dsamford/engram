#![allow(clippy::disallowed_methods)]
//! A STATEMENT WHOSE BATCHES COMMITTED IS NEVER RUN AGAIN WHOLE (ledger L-2640).
//!
//! `CALL { … } IN TRANSACTIONS` commits its batches as the statement runs, and
//! a clause after it that writes does so in the transaction that follows the
//! last batch, which the statement's own commit publishes. When that commit
//! lost a race, the server ran the whole statement again, as it runs one that
//! published nothing, and every batch was written again. Now the lost race is
//! the answer, and the statement is answered as one that took effect:
//! `Neo.ClientError.Statement.ExecutionFailed`, saying which batches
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
/// What it says of the first CALL's batches, and of all that came after them.
const COMMITTED: &str = "what 3 batches of its CALL { ... } IN TRANSACTIONS, of 30 rows, had committed before it was \
                         refused stands, and nothing it wrote after them does";
const ONE_COMMITTED: &str = "what 1 batch of its CALL { ... } IN TRANSACTIONS, of 1 row, had committed before it was \
                             refused stands, and nothing it wrote after them does";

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
/// client is told `ExecutionFailed`, that the statement took effect, that its
/// batches stand and nothing after them does, and the MERGE's node is the
/// other session's alone.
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
        "the answer does not say the statement took effect and that its batches alone stand: {message}"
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

/// A SECOND BATCHED CALL THAT LOSES FOR GOOD IS ANSWERED AS COMMITTED TOO. The
/// first CALL's thirty nodes are committed. Inside the second's MERGE another
/// session deletes the node its row holds: its batch meets a conflict, is run
/// again, finds the node gone at every attempt, and the statement fails. It is
/// not run again whole, which would make the thirty nodes twice, and its code
/// is none a driver runs again.
#[test]
fn a_second_batched_call_that_loses_for_good_is_answered_as_committed_and_never_run_again() {
    const TWO_CALLS: &str = "MATCH (p:P {k: 1}) CALL { UNWIND range(1, 30) AS i CREATE (:N {i: i}) } IN TRANSACTIONS \
                             CALL { WITH p MERGE (q:Q {k: 1}) SET p.c = p.k } IN TRANSACTIONS";
    let _serial = serial();
    let g = graph();
    direct(&g, "CREATE (:P {k: 1, c: 0})");
    direct(&g, "CREATE (:Q {k: 0})");
    let mut s = session(&g);
    let fired = Arc::new(AtomicU64::new(0));
    let (other, fires) = (Arc::clone(&g), Arc::clone(&fired));
    g.set_merge_race_hook_for_test(Some(Arc::new(move |_: &Graph| {
        fires.fetch_add(1, Ordering::SeqCst);
        let other = Arc::clone(&other);
        std::thread::scope(|sc| {
            sc.spawn(move || direct(&other, "MATCH (p:P {k: 1}) DETACH DELETE p"));
        });
    })));
    let before = reruns();
    let r = run(&mut s, TWO_CALLS);
    g.set_merge_race_hook_for_test(None);
    assert_eq!(fired.load(Ordering::SeqCst), 1, "the fixture: the other session's delete never landed");
    never_run_again(&g, &r, reruns() - before, ONE_COMMITTED);
    assert_eq!(count(&g, "MATCH (q:Q {k: 1}) RETURN count(q) AS n"), vec![vec![Value::Int(0)]], "a batch that failed left its node");
}

/// AND ONE WHOSE COMMIT LOSES WITH NO ATTEMPT LEFT: its conflict is the answer,
/// which of a statement that published nothing is a driver's to run again.
#[test]
fn a_second_batched_call_whose_last_attempt_loses_is_answered_as_committed_and_never_run_again() {
    const TWO_CALLS: &str = "UNWIND range(1, 30) AS i CALL { WITH i CREATE (:N {i: i}) } IN TRANSACTIONS OF 10 ROWS \
                             WITH count(*) AS c CALL { WITH c MERGE (p:P {k: 1}) SET p.c = c } IN TRANSACTIONS";
    let _serial = serial();
    let g = graph();
    g.set_autocommit_retry_limit(1);
    let mut s = session(&g);
    let fired = Arc::new(AtomicU64::new(0));
    commit_the_merged_node(&g, Arc::clone(&fired));
    let before = reruns();
    let r = run(&mut s, TWO_CALLS);
    g.set_merge_race_hook_for_test(None);
    assert_eq!(fired.load(Ordering::SeqCst), 1, "the fixture: the other session's commit never landed");
    never_run_again(&g, &r, reruns() - before, COMMITTED);
}

/// `r` says that the statement took effect and `what` of it stands, by a code
/// no driver runs again, and the first CALL's nodes are there once.
fn never_run_again(g: &Graph, r: &[(u8, Vec<Pack>)], ran_again: u64, what: &str) {
    assert_eq!(batches_written(g), once(), "the first CALL's nodes are not there once: {ran_again} rerun(s)");
    let (code, message) = failure(r);
    assert_eq!(code, TOOK_EFFECT_CODE, "the statement whose batches committed was answered {code}: {message}");
    assert!(
        message.starts_with(TOOK_EFFECT) && message.contains(what),
        "the answer does not say the statement took effect and that its batches alone stand: {message}"
    );
    assert_eq!(ran_again, 0, "the server ran the statement again");
}

/// Every attempt's MERGE is undone: another session moves the clock it reads.
fn move_the_clock_at_every_attempt(g: &Graph, fired: Arc<AtomicU64>) {
    g.set_merge_race_hook_for_test(Some(Arc::new(move |g: &Graph| {
        fired.fetch_add(1, Ordering::SeqCst);
        std::thread::scope(|sc| {
            sc.spawn(|| direct(g, "MATCH (c:Clock) SET c.n = c.n + 1"));
        });
        move_the_clock_at_every_attempt(g, Arc::clone(&fired));
    })));
}

/// A STATEMENT THAT WAITED TO TRY A BATCH AGAIN IS NOT RUN AGAIN WHOLE. ON
/// ERROR RETRY's time is the statement's: run again after its conflict, it had
/// that time once more at every run, thousands of times over. Its one batch is
/// tried twice, nothing was committed, and the client is told the conflict.
#[test]
fn a_statement_that_waited_to_try_a_batch_again_is_not_run_again() {
    let _serial = serial();
    let g = graph();
    g.set_autocommit_retry_limit(3);
    direct(&g, "CREATE (:Clock {n: 0})");
    let mut s = session(&g);
    let fired = Arc::new(AtomicU64::new(0));
    move_the_clock_at_every_attempt(&g, Arc::clone(&fired));
    let before = reruns();
    let r = run(
        &mut s,
        "UNWIND [1] AS i CALL { WITH i MATCH (c:Clock) MERGE (:N {i: i, n: c.n}) } IN TRANSACTIONS ON ERROR RETRY 0 SECONDS",
    );
    g.set_merge_race_hook_for_test(None);
    assert_eq!(fired.load(Ordering::SeqCst), 2, "a statement that waited to try its batch again was run again whole");
    assert_eq!(reruns() - before, 0);
    let (code, message) = failure(&r);
    assert_eq!(code, "Neo.TransientError.Transaction.Outdated", "{message}");
    assert_eq!(count(&g, "MATCH (n:N) RETURN count(n) AS n"), vec![vec![Value::Int(0)]]);
}

/// A STATEMENT WITH ON ERROR RETRY TAKES NO LOCK OF THE QUEUE. Its batch writes
/// nothing, so when the commit of what follows it loses to a write of the same
/// node the server runs it again whole; a statement without RETRY queues for
/// that node's lock and holds it as it runs. This one might wait with it held,
/// for as long as its time to retry, and every writer of the node behind it.
#[test]
fn a_statement_that_may_wait_to_retry_takes_no_lock_of_the_queue() {
    let _serial = serial();
    let escalations = || engram_bolt::counters::ESCALATIONS.load(Ordering::SeqCst);
    for (behind, queued) in [("", 1), ("ON ERROR FAIL", 1), ("ON ERROR RETRY", 0), ("ON ERROR RETRY 1 SECOND THEN CONTINUE", 0)] {
        let g = graph();
        assert!(g.conflict_escalation_enabled(), "the premise");
        let mut s = session(&g);
        let other = Arc::clone(&g);
        g.set_merge_race_hook_for_test(Some(Arc::new(move |_: &Graph| {
            std::thread::scope(|sc| {
                sc.spawn(|| direct(&other, "MATCH (p:P {k: 0}) SET p.c = 5"));
            });
        })));
        let (before, runs) = (escalations(), reruns());
        let r = run(
            &mut s,
            &format!(
                "UNWIND [1] AS i CALL {{ WITH i MATCH (x:Nobody) SET x.i = i }} IN TRANSACTIONS {behind} \
                 WITH count(*) AS n MATCH (p:P {{k: 0}}) MERGE (q:Q {{k: 1}}) SET p.c = coalesce(p.c, 0) + n"
            ),
        );
        g.set_merge_race_hook_for_test(None);
        assert_eq!(r.last().map(|(t, _)| *t), Some(SUCCESS), "`{behind}`: {:?}", failure(&r));
        assert_eq!(reruns() - runs, 1, "`{behind}`: the premise: its commit lost once, and it was run again");
        assert_eq!(escalations() - before, queued, "`{behind}`: a statement was, or was not, queued for a lock");
        assert_eq!(count(&g, "MATCH (p:P {k: 0}) RETURN p.c AS c"), vec![vec![Value::Int(6)]], "`{behind}`");
    }
}

/// One CSV file, another at each opening after so many.
struct OneFile {
    opened: AtomicU64,
    same_for: u64,
}

struct Text(&'static [u8], i128);

impl engram_graph::csv_source::CsvSource for OneFile {
    fn open(
        &self,
        _: Realm,
        _: Namespace,
        _: &str,
    ) -> Result<Box<dyn engram_graph::csv_source::CsvFile>, engram_graph::csv_source::CsvRefusal> {
        let n = self.opened.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(Text(b"7\n", i128::from(n >= self.same_for))))
    }
}

impl engram_graph::csv_source::CsvFile for Text {
    fn identity(&self) -> engram_graph::csv_source::CsvIdentity {
        engram_graph::csv_source::CsvIdentity { volume: 1, index: 1, bytes: 2, changed: self.1 }
    }
    fn read(&mut self, into: &mut [u8]) -> Result<usize, engram_graph::csv_source::CsvRefusal> {
        let n = into.len().min(self.0.len());
        into[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

/// A STATEMENT RUN AGAIN READS THE CSV FILE IT READ. Its commit loses a race
/// and the server runs it again: the file unchanged, it is answered; changed
/// between the two runs, it is refused, since what it answered would be neither
/// file's.
#[test]
fn a_statement_run_again_reads_the_csv_file_it_read() {
    let _serial = serial();
    for (same_for, answered) in [(u64::MAX, true), (1, false)] {
        let g = graph();
        let file = Arc::new(OneFile { opened: AtomicU64::new(0), same_for });
        g.set_csv_source(Some(Arc::clone(&file) as Arc<dyn engram_graph::csv_source::CsvSource>));
        let mut s = session(&g);
        let fired = Arc::new(AtomicU64::new(0));
        commit_the_merged_node(&g, Arc::clone(&fired));
        let before = reruns();
        let r = run(&mut s, "LOAD CSV FROM 'a.csv' AS row MERGE (p:P {k: 1}) SET p.c = row[0]");
        g.set_merge_race_hook_for_test(None);
        assert_eq!((fired.load(Ordering::SeqCst), reruns() - before), (1, 1), "the premise: it lost once and was run again");
        assert_eq!(file.opened.load(Ordering::SeqCst), 2);
        let wrote = count(&g, "MATCH (p:P {k: 1}) RETURN p.c AS c");
        if answered {
            assert_eq!(r.last().map(|(t, _)| *t), Some(SUCCESS), "{:?}", failure(&r));
            assert_eq!(wrote, vec![vec![Value::Str("7".into())]]);
        } else {
            let (_, message) = failure(&r);
            assert!(message.contains("changed since this statement first read it"), "a statement run again read another file: {message}");
            assert_eq!(wrote, vec![vec![Value::Null]], "it wrote, though it was refused");
        }
    }
}
