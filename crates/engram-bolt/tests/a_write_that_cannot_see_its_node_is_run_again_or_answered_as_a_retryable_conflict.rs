#![allow(clippy::disallowed_methods)]
//! A WRITE THAT CANNOT SEE ITS NODE IS RUN AGAIN, OR ANSWERED WITH THE CODE A
//! DRIVER RETRIES (ledger L-2630).
//!
//! A statement that may write matches the graph as it stands, and its writes
//! read their targets at its transaction's snapshot: a node another session
//! committed after the transaction began is matched and not found. The write
//! answered "node N does not exist", `Neo.ClientError.Statement.ExecutionFailed`,
//! which no driver runs again; 32 sessions running `MERGE (n {id}) SET n.x` met
//! it in 7 of 4,800 statements. It is the conflict it is now: an autocommit
//! statement is run again by the server, within its bound, and past it, and in
//! an explicit transaction, the client is answered
//! `Neo.TransientError.Transaction.Outdated`.
//!
//! A rerun never sends a row twice, nor a row of an attempt thrown away: an
//! autocommit write's rows are held in its result until its attempt commits,
//! and go out at its PULL. Its summary counts the attempt that committed alone,
//! and a batch of `CALL { } IN TRANSACTIONS` run again counts once.
//!
//! A statement meets such a node as it runs only where it reads the node
//! first after the other commit landed. The graph is served as the server
//! serves one, precision locking on, and over many rows a statement's MERGE
//! has made each row's node in its attempt before the SET after it makes its
//! first change: a node another session commits then is met at the attempt's
//! commit, on the node's uniqueness marker, and the server runs the statement
//! again as it runs one whose commit lost. A write in a clause after the
//! commit landed, `MERGE … WITH … MATCH … SET`, meets it as it runs. Which way
//! each test goes is read off the statement's own counters.
//!
//! Each conflict is made deterministic with a hook: the write-back hook,
//! inside the statement's first change to an entity, or the MERGE race hook,
//! inside a MERGE that finds nothing. There another thread commits a node the
//! statement reads later.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use engram_bolt::{BoltServer, Decoder, Pack};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt, set_write_back_hook_for_test};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
const FAILURE: u8 = 0x7F;
const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const BEGIN: u8 = 0x11;
const ROLLBACK: u8 = 0x13;

/// The 6.x driver's handshake: manifest v1, then the pick of 6.0.
const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, // magic
    0x00, 0x00, 0x01, 0xFF, // manifest v1
    0x00, 0x08, 0x08, 0x05, // 5.8 back to 5.0
    0x00, 0x02, 0x04, 0x04, // 4.4 back to 4.2
    0x00, 0x00, 0x00, 0x03, // 3.0
];
const PICK_6_0: [u8; 5] = [0x00, 0x00, 0x00, 0x06, 0x00];
/// The labels the tests merge.
const LABELS: [&str; 4] = ["B", "C", "K", "W"];
const RETRYABLE: &str = "Neo.TransientError.Transaction.Outdated";

/// The counters that say which way a statement met the other commit and was
/// run again: a write that met its target newer than its attempt as it ran,
/// the server's reruns for such a conflict and for a lost commit, and a
/// batch's of `CALL { } IN TRANSACTIONS` for each.
const MET_AS_IT_RAN: &str = "graph.a write found its target committed after its transaction began, and answered the conflict";
const RERUN_AS_IT_RAN: &str = "bolt.autocommit statements re-run on a conflict met as they ran";
const RERUN_AT_COMMIT: &str = "bolt.autocommit statements re-run on conflict";
const BATCH_RERUN_AS_IT_RAN: &str = "interp.CALL IN TRANSACTIONS ran a batch again after a conflict as it ran";
const BATCH_RERUN_AT_COMMIT: &str = "interp.CALL IN TRANSACTIONS ran a batch again after a conflict";

/// A run's replies, and the counters it moved.
type Counted = (Vec<(u8, Vec<Pack>)>, BTreeMap<String, u64>);

/// RUN and PULL `q`, every reply, and the counters the statement moved.
fn run_counted(s: &mut BoltServer, q: &str) -> Counted {
    engram_observe::with_counters(|| run(s, q))
}

/// What `counted` holds for `name`, 0 for a counter not moved.
fn moved(counted: &BTreeMap<String, u64>, name: &str) -> u64 {
    counted.get(name).copied().unwrap_or(0)
}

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

fn ctl(s: &mut BoltServer, tag: u8) -> Vec<(u8, Vec<Pack>)> {
    replies(&s.feed(&msg(tag, vec![empty_map()])).expect("feed"))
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

/// The `stats` of the PULL's SUCCESS: what the statement changed.
fn stats(r: &[(u8, Vec<Pack>)]) -> BTreeMap<String, Value> {
    let (_, fields) = r.last().expect("a reply");
    match meta(fields).get("stats") {
        Some(Value::Map(m)) => m.clone(),
        None => BTreeMap::new(),
        other => panic!("stats is not a map: {other:?}"),
    }
}

/// The FAILURE's code, or what came instead.
fn failure_code(r: &[(u8, Vec<Pack>)]) -> String {
    match r.first() {
        Some((FAILURE, fields)) => match meta(fields).get("code") {
            Some(Value::Str(c)) => format!("{c}: {:?}", meta(fields).get("message")),
            other => panic!("a FAILURE's code: {other:?}"),
        },
        _ => format!("no FAILURE: {r:?}"),
    }
}

/// A graph whose merged labels are keyed: a MERGE then finds the node another
/// session committed meanwhile, whatever it had looked up before.
fn graph() -> Arc<Graph> {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    // As the server serves a graph: what a statement looked for conflicts too.
    g.set_precision_locking(true);
    for label in LABELS {
        direct(&g, &format!("CREATE CONSTRAINT {label}_id FOR (n:{label}) REQUIRE n.id IS UNIQUE"));
    }
    g
}

/// The tests of this file one at a time: they read the server's counters
/// before and after, and set hooks a statement of another would meet.
fn serial() -> MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn direct(g: &Graph, q: &str) {
    run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
}

/// Arm the write-back hook so that the statement's change number `at`
/// (counting from 1) commits `q` from another thread, as another session's
/// commit landing inside the statement; `fired` counts the changes seen.
fn commit_at_change(g: &Arc<Graph>, at: u64, q: &'static str, fired: Arc<AtomicU64>) {
    let g = Arc::clone(g);
    set_write_back_hook_for_test(Some(Box::new(move |_: &Graph| {
        let n = fired.fetch_add(1, Ordering::SeqCst) + 1;
        if n == at {
            let other = Arc::clone(&g);
            std::thread::scope(|sc| {
                sc.spawn(move || direct(&other, q));
            });
        } else {
            commit_at_change(&g, at, q, Arc::clone(&fired));
        }
    })));
}

/// AN AUTOCOMMIT WRITE WHOSE COMMIT LOSES TO A NODE ANOTHER SESSION MADE IN
/// THE MIDDLE OF IT IS RUN AGAIN, AND EACH ROW GOES OUT ONCE.
/// `UNWIND … MERGE … SET … RETURN` over forty rows, thirty-nine of whose nodes
/// stand. Its MERGE makes the twentieth row's node in the attempt, and inside
/// the SET's first change another session commits that node too. The attempt
/// loses at its commit, on the node's uniqueness marker; the server runs the
/// statement again as it runs one whose commit lost, and the rerun's MERGE
/// matches the other session's node. The client is answered the forty rows
/// once each, in order, and nothing of the attempt thrown away; no id is held
/// twice.
#[test]
fn an_autocommit_write_whose_commit_loses_to_another_sessions_node_is_run_again_and_each_row_goes_out_once() {
    let _serial = serial();
    let g = graph();
    direct(&g, "UNWIND range(1, 40) AS i WITH i WHERE i <> 20 CREATE (:W {id: i})");
    let mut s = session(&g);
    let fired = Arc::new(AtomicU64::new(0));
    commit_at_change(&g, 1, "CREATE (:W {id: 20})", Arc::clone(&fired));
    let (r, counted) = run_counted(&mut s, "UNWIND range(1, 40) AS i MERGE (n:W {id: i}) SET n.x = i RETURN i");
    set_write_back_hook_for_test(None);
    assert!(fired.load(Ordering::SeqCst) >= 1, "the fixture: the competitor never committed");
    assert!(
        r.first().is_some_and(|(t, _)| *t == SUCCESS) && r.last().is_some_and(|(t, _)| *t == SUCCESS),
        "the statement whose commit lost was not run again and answered: {}",
        failure_code(&r)
    );
    assert_eq!(
        (moved(&counted, RERUN_AT_COMMIT), moved(&counted, RERUN_AS_IT_RAN), moved(&counted, MET_AS_IT_RAN)),
        (1, 0, 0),
        "the statement was not run again once, by its lost commit alone"
    );
    let got = rows(&r);
    let want: Vec<Vec<Value>> = (1..=40).map(|i| vec![Value::Int(i)]).collect();
    assert_eq!(got, want, "the rows went out other than once each, in order");
    let count = |q: &str| run_stmt(&g, &parse_any(q).expect("parses"), BTreeMap::new()).expect("count").rows;
    assert_eq!(count("MATCH (n:W) WHERE n.x = n.id RETURN count(n) AS n"), vec![vec![Value::Int(40)]], "the rerun did not set every node");
    assert_eq!(
        count("MATCH (n:W) WITH n.id AS id, count(*) AS c WHERE c > 1 RETURN count(*) AS n"),
        vec![vec![Value::Int(0)]],
        "an id is held by two nodes"
    );
}

/// THE SUMMARY COUNTS THE ATTEMPT THAT COMMITTED ALONE. Twenty rows MERGE and
/// SET; the first attempt makes the twenty nodes, and inside its SET's first
/// change another session commits the tenth. The attempt loses at its commit
/// and is thrown away. The summary is the rerun's: nineteen nodes made, each
/// with its label and its `id`, and twenty `x` set — nothing of the first
/// attempt.
#[test]
fn the_summary_counts_the_attempt_that_committed_alone() {
    let _serial = serial();
    let g = graph();
    let mut s = session(&g);
    let fired = Arc::new(AtomicU64::new(0));
    commit_at_change(&g, 1, "CREATE (:K {id: 10})", Arc::clone(&fired));
    let (r, counted) = run_counted(&mut s, "UNWIND range(1, 20) AS i MERGE (n:K {id: i}) SET n.x = i");
    set_write_back_hook_for_test(None);
    assert_eq!(r.last().map(|(t, _)| *t), Some(SUCCESS), "the statement was not answered: {}", failure_code(&r));
    assert_eq!(
        (moved(&counted, RERUN_AT_COMMIT), moved(&counted, RERUN_AS_IT_RAN)),
        (1, 0),
        "the statement was not run again once, by its lost commit alone"
    );
    let st = stats(&r);
    assert_eq!(
        (st.get("nodes-created"), st.get("labels-added"), st.get("properties-set")),
        (Some(&Value::Int(19)), Some(&Value::Int(19)), Some(&Value::Int(39))),
        "the summary counted other than the attempt that committed: {st:?}"
    );
}

/// The statement of the run-again test: its MERGE finds nothing, where the
/// MERGE race hook commits `(:B {id: 7})` from another thread, and only then
/// does it read `:B`. Its MATCH seeks the node by its uniqueness marker,
/// which the committed store answers, and its SET reads the node at the
/// attempt's snapshot, which does not hold it.
const MEETS_ONE_ONCE: &str = "MERGE (a:Q {id: 0}) WITH a MATCH (n:B {id: 7}) SET n.x = 1";

/// A WRITE THAT MEETS A NODE NEWER THAN ITS ATTEMPT AS IT RUNS IS RUN AGAIN,
/// BY THE ARM FOR SUCH A CONFLICT, WITH PRECISION LOCKING ON. The race hook
/// commits the node once, inside the first attempt: the attempt's SET meets
/// it and the attempt ends with nothing applied; the server runs the
/// statement again once, as a conflict met as it ran and not as a lost
/// commit, and the rerun, whose snapshot holds the node, sets it. One write
/// met its target newer than its attempt, one rerun for it, none for a lost
/// commit, and the statement's effect is there once.
#[test]
fn a_write_meeting_a_node_newer_than_its_attempt_is_run_again_as_a_conflict_met_as_it_ran() {
    let _serial = serial();
    let g = graph();
    let mut s = session(&g);
    let fired = Arc::new(AtomicU64::new(0));
    let other = Arc::clone(&g);
    let seen = Arc::clone(&fired);
    g.set_merge_race_hook_for_test(Some(Arc::new(move |_: &Graph| {
        seen.fetch_add(1, Ordering::SeqCst);
        let other = Arc::clone(&other);
        std::thread::scope(|sc| {
            sc.spawn(move || direct(&other, "CREATE (:B {id: 7})"));
        });
    })));
    let (r, counted) = run_counted(&mut s, MEETS_ONE_ONCE);
    g.set_merge_race_hook_for_test(None);
    assert_eq!(fired.load(Ordering::SeqCst), 1, "the fixture: the other session's commit never landed");
    assert_eq!(
        r.last().map(|(t, _)| *t),
        Some(SUCCESS),
        "the statement whose write met a newer node was not run again and answered: {}",
        failure_code(&r)
    );
    assert_eq!(
        (moved(&counted, MET_AS_IT_RAN), moved(&counted, RERUN_AS_IT_RAN), moved(&counted, RERUN_AT_COMMIT)),
        (1, 1, 0),
        "the statement was not run again once, by the conflict its write met as it ran"
    );
    assert_eq!(published(&g), vec![vec![Value::Int(1), Value::Int(1)]], "the rerun's effect is not there once");
}

/// IN AN EXPLICIT TRANSACTION THE WRITE IS ANSWERED WITH THE CODE A DRIVER
/// RETRIES. The transaction has begun and read; another session commits a
/// node; the transaction's `MATCH … SET` matches it and is answered
/// `Neo.TransientError.Transaction.Outdated`, where it was answered
/// `ExecutionFailed`, "node N does not exist".
#[test]
fn in_an_explicit_transaction_a_write_on_a_newer_node_is_answered_with_the_code_a_driver_retries() {
    let _serial = serial();
    let g = graph();
    let mut s = session(&g);
    assert_eq!(ctl(&mut s, BEGIN)[0].0, SUCCESS, "BEGIN");
    assert_eq!(run(&mut s, "RETURN 1").last().map(|(t, _)| *t), Some(SUCCESS), "the transaction reads");
    direct(&g, "CREATE (:E {id: 1})");
    let r = run(&mut s, "MATCH (n:E {id: 1}) SET n.x = 1 RETURN n.x");
    let code = failure_code(&r);
    assert!(code.starts_with(RETRYABLE), "the write on a node newer than its transaction was answered {code}");
    assert!(rows(&r).is_empty(), "a row went out of a statement that failed: {r:?}");
    let _ = ctl(&mut s, ROLLBACK);
}

/// Arm the MERGE race hook so that every MERGE that finds nothing commits
/// `(:B {id: next})` from another thread, `next` counting up from 7, and counts
/// in `fired` how often it did: once an attempt of a statement whose one MERGE
/// finds nothing in each attempt.
fn commit_a_newer_b_at_each_attempt(g: &Arc<Graph>, next: Arc<AtomicI64>, fired: Arc<AtomicU64>) {
    let armed = Arc::clone(g);
    g.set_merge_race_hook_for_test(Some(Arc::new(move |_: &Graph| {
        fired.fetch_add(1, Ordering::SeqCst);
        let id = next.fetch_add(1, Ordering::SeqCst);
        let other = Arc::clone(&armed);
        std::thread::scope(|sc| {
            sc.spawn(move || direct(&other, &format!("CREATE (:B {{id: {id}}})")));
        });
        commit_a_newer_b_at_each_attempt(&armed, Arc::clone(&next), Arc::clone(&fired));
    })));
}

/// The statement of the bound's tests: its MERGE finds nothing in every
/// attempt (what it creates goes with the attempt), the hook commits a newer
/// `:B` there, and only then does the statement first read `:B`: its MATCH
/// finds the node committed after the attempt's transaction began, and its
/// SET, reading it at the snapshot, meets the conflict. Every attempt, for
/// certain.
const MEETS_ONE_EACH_ATTEMPT: &str = "MERGE (a:Q {id: 0}) WITH a MATCH (n:B) WHERE n.id >= 7 SET n.x = 1";

/// What a statement of the bound's tests left published: `:B` nodes with `x`
/// set, and `:Q` nodes.
fn published(g: &Graph) -> Vec<Vec<Value>> {
    run_stmt(
        g,
        &parse_any("OPTIONAL MATCH (n:B) WHERE n.x IS NOT NULL WITH count(n) AS b OPTIONAL MATCH (q:Q) RETURN b, count(q) AS q")
            .expect("parses"),
        BTreeMap::new(),
    )
    .expect("count")
    .rows
}

/// PAST THE BOUND THE CLIENT GETS THE CONFLICT, NEVER "DOES NOT EXIST", FOR
/// CERTAIN. Three reruns allowed and the escalation off; every attempt meets a
/// node committed inside it, as [`MEETS_ONE_EACH_ATTEMPT`] makes sure. The
/// statement runs four times — the hook fires once an attempt, and the server
/// counts three reruns — and the fourth's conflict is the answer,
/// `Neo.TransientError.Transaction.Outdated`. Nothing of any attempt was
/// published.
#[test]
fn past_the_bound_the_client_gets_the_conflict_and_never_does_not_exist() {
    let _serial = serial();
    let g = graph();
    g.set_autocommit_retry_limit(3);
    g.set_conflict_escalation(false);
    let mut s = session(&g);
    let fired = Arc::new(AtomicU64::new(0));
    commit_a_newer_b_at_each_attempt(&g, Arc::new(AtomicI64::new(7)), Arc::clone(&fired));
    let reruns = engram_bolt::counters::AUTOCOMMIT_RERUNS.load(Ordering::SeqCst);
    let (r, counted) = run_counted(&mut s, MEETS_ONE_EACH_ATTEMPT);
    g.set_merge_race_hook_for_test(None);
    let code = failure_code(&r);
    assert!(code.starts_with(RETRYABLE), "past the bound the client was answered {code}");
    assert!(!code.contains("does not exist"), "past the bound the client was told the node does not exist: {code}");
    assert_eq!(fired.load(Ordering::SeqCst), 4, "the statement did not run once and three times again");
    assert_eq!(
        engram_bolt::counters::AUTOCOMMIT_RERUNS.load(Ordering::SeqCst) - reruns,
        3,
        "the server did not count three reruns"
    );
    assert_eq!(
        (moved(&counted, MET_AS_IT_RAN), moved(&counted, RERUN_AS_IT_RAN), moved(&counted, RERUN_AT_COMMIT)),
        (4, 3, 0),
        "each attempt did not meet the conflict as it ran"
    );
    assert_eq!(published(&g), vec![vec![Value::Int(0), Value::Int(0)]], "an attempt thrown away published a write");
}

/// WITH NO RERUN ALLOWED THE FIRST CONFLICT IS THE ANSWER. A retry limit of 0:
/// one attempt, its conflict answered `Outdated`, nothing published.
#[test]
fn with_no_rerun_allowed_the_first_conflict_is_the_answer() {
    let _serial = serial();
    let g = graph();
    g.set_autocommit_retry_limit(0);
    let mut s = session(&g);
    let fired = Arc::new(AtomicU64::new(0));
    commit_a_newer_b_at_each_attempt(&g, Arc::new(AtomicI64::new(7)), Arc::clone(&fired));
    let reruns = engram_bolt::counters::AUTOCOMMIT_RERUNS.load(Ordering::SeqCst);
    let r = run(&mut s, MEETS_ONE_EACH_ATTEMPT);
    g.set_merge_race_hook_for_test(None);
    let code = failure_code(&r);
    assert!(code.starts_with(RETRYABLE), "with no rerun allowed the client was answered {code}");
    assert_eq!(fired.load(Ordering::SeqCst), 1, "the statement ran other than once");
    assert_eq!(engram_bolt::counters::AUTOCOMMIT_RERUNS.load(Ordering::SeqCst) - reruns, 0, "it was run again");
    assert_eq!(published(&g), vec![vec![Value::Int(0), Value::Int(0)]], "the refused attempt published a write");
}

/// A STATEMENT THAT MEETS NEWER NODES ATTEMPT AFTER ATTEMPT HAS ONE EFFECT,
/// HOWEVER IT IS ANSWERED. Thirty rows MERGE and SET while every change of
/// every attempt commits another `:B` from another thread, with the
/// escalation as the server has it: whether an attempt reaches a row whose
/// node was committed inside it depends on how far the commits run ahead, so
/// the answer is a success or the conflict past the bound, and the test does
/// not choose. Either way it is never "does not exist", every id is held by
/// one node, and the server counts no more than three reruns. A success's
/// effect is there exactly once: each of the thirty ids has `x` equal to it.
/// The conflict's is not there at all. The escalation cannot make an attempt
/// win: it queues the losers on the store's entity lock, which a plain commit
/// does not wait on, and leaves the commit's validation to decide
/// (`Graph::lock_conflict_key`). How many reruns and escalations it took is
/// printed.
#[test]
fn a_statement_meeting_newer_nodes_attempt_after_attempt_has_one_effect_however_it_is_answered() {
    let _serial = serial();
    let g = graph();
    g.set_autocommit_retry_limit(3);
    direct(&g, "CREATE (:B {id: 1})");
    let mut s = session(&g);
    let next = Arc::new(AtomicI64::new(3));
    let fired = Arc::new(AtomicU64::new(0));
    fn arm(g: Arc<Graph>, next: Arc<AtomicI64>, fired: Arc<AtomicU64>) {
        set_write_back_hook_for_test(Some(Box::new(move |_: &Graph| {
            fired.fetch_add(1, Ordering::SeqCst);
            let id = next.fetch_add(1, Ordering::SeqCst);
            let other = Arc::clone(&g);
            std::thread::scope(|sc| {
                sc.spawn(move || direct(&other, &format!("CREATE (:B {{id: {id}}})")));
            });
            arm(g, next, fired);
        })));
    }
    arm(Arc::clone(&g), Arc::clone(&next), Arc::clone(&fired));
    let (reruns, escalations) = (
        engram_bolt::counters::AUTOCOMMIT_RERUNS.load(Ordering::SeqCst),
        engram_bolt::counters::ESCALATIONS.load(Ordering::SeqCst),
    );
    let r = run(&mut s, "UNWIND range(1, 30) AS i MERGE (n:B {id: i}) SET n.x = i");
    set_write_back_hook_for_test(None);
    let ran_again = engram_bolt::counters::AUTOCOMMIT_RERUNS.load(Ordering::SeqCst) - reruns;
    let escalated = engram_bolt::counters::ESCALATIONS.load(Ordering::SeqCst) - escalations;
    let answered = r.last().is_some_and(|(t, _)| *t == SUCCESS);
    println!(
        "answered {}, run again {ran_again} time(s), escalated {escalated} time(s), {} change(s)",
        if answered { "SUCCESS".to_string() } else { failure_code(&r) },
        fired.load(Ordering::SeqCst)
    );
    assert!(answered || failure_code(&r).starts_with(RETRYABLE), "answered {}", failure_code(&r));
    assert!(!failure_code(&r).contains("does not exist"), "the client was told a node does not exist");
    assert!(ran_again <= 3, "the statement was run again {ran_again} times, past its bound of three");
    let count = |q: &str| run_stmt(&g, &parse_any(q).expect("parses"), BTreeMap::new()).expect("count").rows;
    assert_eq!(
        count("MATCH (n:B) WITH n.id AS id, count(*) AS c WHERE c > 1 RETURN count(*) AS n"),
        vec![vec![Value::Int(0)]],
        "an id is held by two nodes"
    );
    let set = count("MATCH (n:B) WHERE n.x IS NOT NULL RETURN count(n) AS n, sum(CASE WHEN n.x = n.id THEN 1 ELSE 0 END) AS own");
    if answered {
        assert_eq!(set, vec![vec![Value::Int(30), Value::Int(30)]], "the success's effect is not there exactly once");
    } else {
        assert_eq!(set, vec![vec![Value::Int(0), Value::Int(0)]], "the conflict's attempts published a write");
    }
}

/// A BATCH OF `CALL { } IN TRANSACTIONS` RUN AGAIN AFTER A CONFLICT IS COUNTED
/// ONCE. Thirty rows in batches of ten MERGE and SET; inside the second
/// batch's first change another session commits the node its fifth row
/// merges, and the batch is run again, as one whose commit lost is. Every row
/// is written, the batches before it stand, and the summary counts each
/// batch's committed attempt alone: twenty-nine nodes made, each with its
/// label and its `id`, and thirty `x` set.
#[test]
fn a_batch_of_call_in_transactions_run_again_after_a_conflict_is_counted_once() {
    let _serial = serial();
    let g = graph();
    let mut s = session(&g);
    let fired = Arc::new(AtomicU64::new(0));
    // Ten changes in the first batch, one a row; the second batch's first is
    // the eleventh.
    commit_at_change(&g, 11, "CREATE (:C {id: 15})", Arc::clone(&fired));
    let (r, counted) =
        run_counted(&mut s, "UNWIND range(1, 30) AS i CALL { WITH i MERGE (n:C {id: i}) SET n.x = i } IN TRANSACTIONS OF 10 ROWS");
    set_write_back_hook_for_test(None);
    assert!(fired.load(Ordering::SeqCst) >= 11, "the fixture: the competitor never committed");
    assert_eq!(r.last().map(|(t, _)| *t), Some(SUCCESS), "the statement was not answered: {}", failure_code(&r));
    // The body runs a row at a time: the fifteenth row's MERGE finds the node
    // the other session committed inside the eleventh's SET, and its SET
    // meets it as it runs. The batch alone is run again, once.
    assert_eq!(
        (
            moved(&counted, MET_AS_IT_RAN),
            moved(&counted, BATCH_RERUN_AS_IT_RAN),
            moved(&counted, BATCH_RERUN_AT_COMMIT),
            moved(&counted, RERUN_AS_IT_RAN) + moved(&counted, RERUN_AT_COMMIT),
        ),
        (1, 1, 0, 0),
        "the batch was not run again once, by the conflict its write met as it ran"
    );
    let st = stats(&r);
    assert_eq!(
        (st.get("nodes-created"), st.get("labels-added"), st.get("properties-set")),
        (Some(&Value::Int(29)), Some(&Value::Int(29)), Some(&Value::Int(59))),
        "a batch run again was counted other than once: {st:?}"
    );
    let left = run_stmt(&g, &parse_any("MATCH (n:C) WHERE n.x = n.id RETURN count(n) AS n").expect("parses"), BTreeMap::new())
        .expect("count")
        .rows;
    assert_eq!(left, vec![vec![Value::Int(30)]], "a row was not written");
}

/// The writes of the tests below: its MERGE finds nothing, where the MERGE race
/// hook commits `(:B {id: 7})`; its MATCH finds that node; its first SET is where
/// the write-back hook deletes it; and its second meets a node that is neither
/// at its snapshot nor in the store (ledger L-2704).
const MEETS_ONE_TAKEN: &str = "MERGE (a:Q {id: 0}) WITH a MATCH (n:B {id: 7}) SET a.x = 1 SET n.x = 1 RETURN n.x AS x";

const TAKEN: &str = "interp.a statement met an entity another's commit took, and answered the conflict";

/// Commit `(:B {id: 7})` at the next MERGE that finds nothing.
fn make_one_at_the_merge(g: &Arc<Graph>) {
    let other = Arc::clone(g);
    g.set_merge_race_hook_for_test(Some(Arc::new(move |_: &Graph| {
        let other = Arc::clone(&other);
        std::thread::scope(|sc| {
            sc.spawn(move || direct(&other, "CREATE (:B {id: 7})"));
        });
    })));
}

/// A NODE ONE SESSION MADE AND ANOTHER TOOK IS NO CLIENT'S ERROR. An autocommit
/// write that meets one is run again by the server, once, and is answered: its
/// MATCH finds nothing by then.
#[test]
fn an_autocommit_write_whose_node_another_session_took_is_run_again() {
    let _serial = serial();
    let g = graph();
    let mut s = session(&g);
    let fired = Arc::new(AtomicU64::new(0));
    make_one_at_the_merge(&g);
    commit_at_change(&g, 1, "MATCH (n:B {id: 7}) DETACH DELETE n", Arc::clone(&fired));
    let (r, counted) = run_counted(&mut s, MEETS_ONE_TAKEN);
    set_write_back_hook_for_test(None);
    g.set_merge_race_hook_for_test(None);
    assert!(fired.load(Ordering::SeqCst) >= 1, "the fixture: the other session's delete never landed");
    assert!(
        r.first().is_some_and(|(t, _)| *t == SUCCESS) && r.last().is_some_and(|(t, _)| *t == SUCCESS),
        "the statement whose node another session took was not run again and answered: {}",
        failure_code(&r)
    );
    assert_eq!((moved(&counted, TAKEN), moved(&counted, RERUN_AS_IT_RAN)), (1, 1), "it was not run again once, for that node");
    assert!(rows(&r).is_empty(), "a row of the attempt thrown away went out: {r:?}");
}

/// IN A MANAGED TRANSACTION the statement is answered with the code its driver
/// runs the transaction again for, and run again it is answered.
#[test]
fn a_managed_transaction_whose_node_another_session_took_is_told_to_run_again() {
    const COMMIT: u8 = 0x12;
    let _serial = serial();
    let g = graph();
    let fired = Arc::new(AtomicU64::new(0));
    let mut s = session(&g);
    assert_eq!(ctl(&mut s, BEGIN)[0].0, SUCCESS, "BEGIN");
    make_one_at_the_merge(&g);
    commit_at_change(&g, 1, "MATCH (n:B {id: 7}) DETACH DELETE n", Arc::clone(&fired));
    let r = run(&mut s, MEETS_ONE_TAKEN);
    set_write_back_hook_for_test(None);
    g.set_merge_race_hook_for_test(None);
    assert!(fired.load(Ordering::SeqCst) >= 1, "the fixture: the other session's delete never landed");
    let code = failure_code(&r);
    assert!(code.starts_with(RETRYABLE), "a write whose node another session took was answered {code}");
    let _ = ctl(&mut s, ROLLBACK);
    // As the driver does: the whole transaction, from its beginning.
    let mut s = session(&g);
    assert_eq!(ctl(&mut s, BEGIN)[0].0, SUCCESS, "BEGIN again");
    let r = run(&mut s, MEETS_ONE_TAKEN);
    assert_eq!(r.last().map(|(t, _)| *t), Some(SUCCESS), "run again it was not answered: {}", failure_code(&r));
    assert_eq!(ctl(&mut s, COMMIT)[0].0, SUCCESS, "COMMIT");
}

/// A BATCH of `CALL { } IN TRANSACTIONS` that meets one is run again, alone.
#[test]
fn a_batch_whose_node_another_session_took_is_run_again() {
    let _serial = serial();
    let g = graph();
    let mut s = session(&g);
    let fired = Arc::new(AtomicU64::new(0));
    make_one_at_the_merge(&g);
    commit_at_change(&g, 1, "MATCH (n:B {id: 7}) DETACH DELETE n", Arc::clone(&fired));
    let (r, counted) = run_counted(
        &mut s,
        "UNWIND [1] AS i CALL { WITH i MERGE (a:Q {id: i}) WITH a MATCH (n:B {id: 7}) SET a.x = 1 SET n.x = 1 } \
         IN TRANSACTIONS OF 1 ROWS",
    );
    set_write_back_hook_for_test(None);
    g.set_merge_race_hook_for_test(None);
    assert!(fired.load(Ordering::SeqCst) >= 1, "the fixture: the other session's delete never landed");
    assert_eq!(
        (r.last().map(|(t, _)| *t), moved(&counted, BATCH_RERUN_AS_IT_RAN), moved(&counted, RERUN_AS_IT_RAN)),
        (Some(SUCCESS), 1, 0),
        "the batch whose node another session took was not run again and answered: {}",
        failure_code(&r)
    );
}

/// A BATCH WHOSE OUTER ROW HOLDS A NODE ANOTHER SESSION TOOK is run again once
/// and no more: its rows are the ones the statement matched before it, the same
/// at every attempt. The batches before it have committed, so the client is not
/// told to run the statement again.
#[test]
fn a_batch_whose_outer_row_is_gone_is_not_run_to_its_bound() {
    let _serial = serial();
    let g = graph();
    direct(&g, "UNWIND range(1, 3) AS i CREATE (:C {id: i})");
    let mut s = session(&g);
    let fired = Arc::new(AtomicU64::new(0));
    commit_at_change(&g, 1, "MATCH (n:C {id: 3}) DETACH DELETE n", Arc::clone(&fired));
    let (r, counted) = run_counted(
        &mut s,
        "MATCH (n:C) WITH n ORDER BY n.id CALL { WITH n SET n.x = 1 } IN TRANSACTIONS OF 1 ROWS",
    );
    set_write_back_hook_for_test(None);
    assert!(fired.load(Ordering::SeqCst) >= 1, "the fixture: the other session's delete never landed");
    let again = moved(&counted, BATCH_RERUN_AS_IT_RAN);
    assert!(again <= 1, "a batch no attempt can finish was run again {again} times");
    let code = failure_code(&r);
    assert!(!code.starts_with("no FAILURE"), "a batch that set nothing was answered: {code}");
    assert!(!code.starts_with("Neo.TransientError"), "a statement whose batches committed was told to run again: {code}");
    let set = run_stmt(&g, &parse_any("MATCH (n:C) WHERE n.x = 1 RETURN count(n) AS n").expect("parses"), BTreeMap::new());
    assert_eq!(set.expect("count").rows, vec![vec![Value::Int(2)]], "the batches before it stand");
}
