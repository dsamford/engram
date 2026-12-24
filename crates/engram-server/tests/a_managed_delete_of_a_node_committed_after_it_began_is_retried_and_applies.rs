#![allow(clippy::disallowed_methods)]
//! A delete of a node committed after its transaction began, over the wire.
//!
//! A transaction's DELETE of a node another session committed after the
//! transaction began matches it and cannot delete it at the transaction's
//! snapshot. Its COMMIT is refused with
//! `Neo.TransientError.Transaction.Outdated`, publishing nothing, and a
//! driver's managed transaction runs it again: the client's `execute_write`
//! sees the first attempt refused with that code, runs the work again in a
//! new transaction, and the node is gone. A client that commits by hand is
//! told the same, and the node stays. The refusal is on the server's metrics.
//!
//! The mark that refuses the commit goes with its transaction. Most tests
//! here run one engine worker, with no lane and no standby worker, so every
//! session's statements and commits run on one thread: after a refused
//! COMMIT, and after a ROLLBACK, the next transaction on the same session and
//! another session's on the same worker each delete a node and commit. One
//! runs two engine workers and the lane, and holds both engine workers with
//! reads that never end between a transaction's DELETE and its COMMIT: the
//! COMMIT runs on another thread than the DELETE, which the log names, and is
//! refused all the same.
//!
//! The server serves TLS with authentication off, as every server test's
//! does. Each test holds one lock, so the process-wide counter it reads moves
//! by its own refusals alone.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::ThreadId;
use std::time::Duration;

use engram_bolt::client::failure_code;
use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_graph::counters::COMMITS_REFUSED_TARGET_NEWER_THAN_SNAPSHOT as REFUSED;
use engram_key::{Namespace, Realm};
use engram_observe::log::{Level, LogSink};
use engram_server::config::SecurityConfig;
use engram_store::Store;
use engram_test_tls::{Client, Stream, pki};

#[path = "support/served.rs"]
mod served;

use served::{Served, serve_until_dropped};

const OUTDATED: &str = "Neo.TransientError.Transaction.Outdated";

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// A server with one engine worker, no lane worker and no standby worker:
/// every session's statements and commits run on its one thread.
fn start() -> Served {
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = engram_server::ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 1,
        lane_workers: 0,
        standby_workers: Some(0),
        ..engram_server::ServerConfig::default()
    };
    serve_until_dropped(|| (Store::new(), Realm(1), Namespace(1)), cfg)
}

fn connect(served: &Served) -> Client {
    for _ in 0..100 {
        if let Ok(c) = engram_test_tls::connect(served.addr) {
            return c;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("the server never became reachable");
}

/// Each row's first column, as an integer.
fn ints(rows: &[Value]) -> Vec<i64> {
    rows.iter()
        .map(|row| match row {
            Value::List(cols) => match cols.first() {
                Some(Value::Int(n)) => *n,
                other => panic!("a row whose first column is not an integer: {other:?}"),
            },
            other => panic!("a row is a list, not {other:?}"),
        })
        .collect()
}

/// How many `Item`s carry `key`, read by an autocommit statement.
fn count(c: &mut Client, key: i64) -> i64 {
    let rows = c.query(&format!("MATCH (n:Item {{key: {key}}}) RETURN count(n)")).expect("count");
    ints(&rows)[0]
}

fn delete(key: i64) -> String {
    format!("MATCH (n:Item {{key: {key}}}) DETACH DELETE n RETURN count(*)")
}

/// A MANAGED DELETE OF A NODE COMMITTED AFTER IT BEGAN IS REFUSED ONCE AND
/// APPLIES ON THE RETRY. The first attempt's transaction begins, another
/// session commits the node, and the attempt deletes it: its COMMIT is
/// refused with `Outdated`. The second attempt, in a new transaction,
/// deletes the node and commits. The node is gone, one refusal is counted,
/// and the server's metrics say so.
#[test]
fn a_managed_delete_of_a_node_committed_after_it_began_is_refused_once_and_applies_on_the_retry() {
    let _serial = serial();
    let served = start();
    let mut t = connect(&served);
    let mut other = connect(&served);
    other.query("UNWIND range(0, 9) AS i CREATE (:Item {key: i})").expect("seed");
    let before = REFUSED.load(Relaxed);
    let managed = t
        .execute_write(NonZeroU32::new(4).expect("four"), |c, attempt| {
            if attempt == 1 {
                // After this attempt's BEGIN: the node is newer than its snapshot.
                other.query("CREATE (:Item {key: 9001})")?;
            }
            c.query(&delete(9001))
        })
        .expect("the managed transaction commits");
    assert_eq!(managed.refused, vec![OUTDATED.to_string()], "the first attempt is refused with Outdated");
    assert_eq!(ints(&managed.value), [1], "the attempt that committed deleted the node");
    assert_eq!(count(&mut other, 9001), 0, "the node is gone");
    let refused = REFUSED.load(Relaxed);
    assert_eq!(refused - before, 1, "one refusal counted");
    let exposition = engram_server::metrics::render(None);
    let line = format!("engram_commits_refused_target_newer_than_snapshot_total {refused}");
    assert!(exposition.lines().any(|l| l == line), "`{line}` is not in the exposition");
}

/// A COMMIT BY HAND OF A DELETE OF A NODE COMMITTED AFTER IT BEGAN IS
/// REFUSED, AND THE NODE STAYS. The statement answers its row; the COMMIT
/// is refused with `Outdated`, a code a driver retries; nothing was
/// published; and the session is Ready for its next statement.
#[test]
fn a_commit_by_hand_of_a_delete_of_a_node_committed_after_it_began_is_refused_and_the_node_stays() {
    let _serial = serial();
    let served = start();
    let mut t = connect(&served);
    let mut other = connect(&served);
    other.query("UNWIND range(0, 9) AS i CREATE (:Item {key: i})").expect("seed");
    t.begin().expect("BEGIN");
    other.query("CREATE (:Item {key: 9002})").expect("the other session's node");
    let rows = t.query(&delete(9002)).expect("the delete");
    assert_eq!(ints(&rows), [1], "the statement answers its row");
    let e = t.commit().expect_err("the COMMIT is refused");
    assert_eq!(failure_code(&e), Some(OUTDATED), "{e}");
    assert!(engram_bolt::server::a_driver_retries(OUTDATED), "a driver runs it again");
    assert_eq!(count(&mut other, 9002), 1, "nothing was published: the node is still there");
    assert_eq!(count(&mut t, 9002), 1, "the session is Ready again");
}

/// THE MARK NEVER OUTLIVES ITS TRANSACTION, ON THE SESSION OR THE WORKER.
/// A transaction whose delete could not see its node ends with a refused
/// COMMIT, or with a ROLLBACK. Then the next transaction on the same
/// session, and another session's transaction on the same worker thread,
/// each delete an old node and commit.
#[test]
fn the_mark_never_outlives_its_transaction_on_the_session_or_the_worker() {
    let _serial = serial();
    let served = start();
    let mut t = connect(&served);
    let mut other = connect(&served);
    other.query("UNWIND range(0, 9) AS i CREATE (:Item {key: i})").expect("seed");
    for (newer, refused, mine, theirs) in [(9003, true, 1, 2), (9004, false, 3, 4)] {
        let end = if refused { "a refused COMMIT" } else { "a ROLLBACK" };
        t.begin().expect("BEGIN");
        other.query(&format!("CREATE (:Item {{key: {newer}}})")).expect("the other session's node");
        assert_eq!(ints(&t.query(&delete(newer)).expect("the delete")), [1]);
        if refused {
            let e = t.commit().expect_err("the COMMIT is refused");
            assert_eq!(failure_code(&e), Some(OUTDATED), "{e}");
        } else {
            t.rollback().expect("ROLLBACK");
        }
        assert_eq!(count(&mut t, newer), 1, "after {end}: the newer node is still there");

        t.begin().expect("the same session's next BEGIN");
        assert_eq!(ints(&t.query(&delete(mine)).expect("its delete")), [1]);
        t.commit()
            .unwrap_or_else(|e| panic!("after {end}: the same session's next transaction commits its delete: {e}"));
        assert_eq!(count(&mut t, mine), 0, "after {end}: the same session's delete took effect");

        other.begin().expect("another session's BEGIN");
        assert_eq!(ints(&other.query(&delete(theirs)).expect("its delete")), [1]);
        other.commit().unwrap_or_else(|e| {
            panic!("after {end}: another session's transaction on the same worker commits its delete: {e}")
        });
        assert_eq!(count(&mut other, theirs), 0, "after {end}: the other session's delete took effect");
    }
}

// ─── A transaction whose statements run on different workers ────────────────

/// A server with two engine workers, the lane as it is by default and no
/// standby worker, which writes each statement it receives to its log by its
/// shape (`trace_statements` under `[diagnostics]`). The line is written by
/// the thread that runs the statement, so the log names the worker.
fn start_two_workers() -> Served {
    let text = format!("{}\n[diagnostics]\ntrace_statements = true\n", pki().unauthenticated_config());
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    let cfg = engram_server::ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 2,
        standby_workers: Some(0),
        ..engram_server::ServerConfig::default()
    };
    serve_until_dropped(|| (Store::new(), Realm(1), Namespace(1)), cfg)
}

/// One line the process logged, with the thread that logged it.
struct Logged {
    thread: ThreadId,
    name: String,
    line: String,
}

/// Every line logged while it is the process's sink, with its thread.
#[derive(Default)]
struct ByThread(Mutex<Vec<Logged>>);

impl ByThread {
    fn lines(&self) -> MutexGuard<'_, Vec<Logged>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The threads that logged a line `which` accepts, each once, by id and
    /// name, in the order of their first such line.
    fn threads(&self, which: impl Fn(&str) -> bool) -> Vec<(ThreadId, String)> {
        let mut out: Vec<(ThreadId, String)> = Vec::new();
        for l in self.lines().iter().filter(|l| which(&l.line)) {
            if !out.iter().any(|(id, _)| *id == l.thread) {
                out.push((l.thread, l.name.clone()));
            }
        }
        out
    }
}

impl LogSink for ByThread {
    fn log(&self, _level: Level, line: &str) {
        let me = std::thread::current();
        let name = me.name().unwrap_or("an unnamed thread").to_string();
        self.lines().push(Logged {
            thread: me.id(),
            name,
            line: line.to_string(),
        });
    }
}

/// Puts the process's sink back when the test ends, passed or not.
struct Restore(Option<Arc<dyn LogSink>>);

impl Drop for Restore {
    fn drop(&mut self) {
        engram_observe::log::set_sink(self.0.take());
    }
}

/// Whether `line` is `trace_statements`' line for a statement whose shape
/// holds `name`, a name the statement binds: a shape keeps a plain name as
/// it is.
fn ran(line: &str, name: &str) -> bool {
    line.starts_with("[bolt] conn ") && line.contains(" RUN ") && line.contains(name)
}

/// A read that streams for longer than any test waits: 2.7 × 10¹⁰ rows of a
/// product of three lists, none of which satisfies its filter. It holds the
/// engine worker that runs it, answering nothing, until its client goes
/// away. It binds `held_worker`, which names its statement line.
const SLOW: &str = "UNWIND range(1, 3000) AS a UNWIND range(1, 3000) AS b UNWIND range(1, 3000) AS c \
                    WITH a, b, c WHERE a + b + c < 0 RETURN count(*) AS held_worker";

const HELLO: u8 = 0x01;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const LOGON: u8 = 0x6A;
const SUCCESS: u8 = 0x70;

/// A driver's handshake, proposing Bolt 5.4.
const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// One message, in one chunk and its end marker.
fn message(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = u16::try_from(payload.len()).expect("one chunk").to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

/// The tag of the next message on `sock`, or `None` when none came within
/// its read timeout.
fn next_tag(sock: &mut Stream) -> Option<u8> {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).ok()?;
        let size = usize::from(u16::from_be_bytes(h));
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, .. }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return Some(tag);
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).ok()?;
        payload.extend_from_slice(&chunk);
    }
}

/// `n` connections past HELLO and LOGON, each of which has sent [`SLOW`].
fn sending_slow_reads(addr: SocketAddr, n: usize) -> Vec<Stream> {
    let mut socks = Vec::new();
    for _ in 0..n {
        let mut sock = engram_test_tls::stream(addr).expect("connect");
        sock.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
        sock.write_all(&DRIVER_HANDSHAKE).expect("handshake");
        let mut version = [0u8; 4];
        sock.read_exact(&mut version).expect("the version");
        sock.write_all(&message(HELLO, vec![map(&[("user_agent", Value::Str("held-worker/1".into()))])]))
            .expect("hello");
        assert_eq!(next_tag(&mut sock), Some(SUCCESS), "HELLO");
        sock.write_all(&message(LOGON, vec![map(&[("scheme", Value::Str("none".into()))])])).expect("logon");
        assert_eq!(next_tag(&mut sock), Some(SUCCESS), "LOGON");
        socks.push(sock);
    }
    for sock in socks.iter_mut() {
        let mut bytes = message(RUN, vec![Pack::Value(Value::Str(SLOW.into())), map(&[]), map(&[])]);
        bytes.extend(message(PULL, vec![map(&[("n", Value::Int(-1))])]));
        sock.write_all(&bytes).expect("the slow read");
    }
    socks
}

/// Whether nothing has come back on `sock` and its connection is open: its
/// statement still runs.
fn unanswered(sock: &mut Stream) -> bool {
    matches!(sock.answered_within(Duration::from_millis(50)), Ok(false))
}

/// THE MARK GOES WITH ITS TRANSACTION FROM ONE WORKER TO ANOTHER. A
/// session's turns are not bound to one thread: each is taken by a worker
/// free to take it. Here a transaction's DELETE of a node committed after it
/// began runs on an engine worker. Then two reads that never end hold both of
/// the server's engine workers, the DELETE's among them, so the lane takes
/// the transaction's COMMIT, on another thread. The COMMIT is refused with
/// `Outdated` all the same, nothing was published, and the retry deletes the
/// node.
///
/// The log names the threads. The DELETE's statement line and each slow
/// read's are written by the worker that runs it (`trace_statements`), and
/// the refusal's line by the thread that runs the COMMIT. That line is
/// written at each power of two of the process's count of refusals, so
/// refusals are made first until the next is one.
#[test]
fn a_commit_on_another_worker_than_its_delete_is_refused_all_the_same() {
    let _serial = serial();
    let served = start_two_workers();
    let mut t = connect(&served);
    let mut other = connect(&served);
    other.query("UNWIND range(0, 9) AS i CREATE (:Item {key: i})").expect("seed");
    let create = |key: i64| format!("CREATE (:Item {{key: {key}}})");

    // Refusals, until the next is a power of two of the count.
    let mut key = 9100;
    for _ in 0..64 {
        if (REFUSED.load(Relaxed) + 1).is_power_of_two() {
            break;
        }
        key += 1;
        t.begin().expect("BEGIN");
        other.query(&create(key)).expect("the other session's node");
        assert_eq!(ints(&t.query(&delete(key)).expect("the delete")), [1]);
        let e = t.commit().expect_err("the COMMIT is refused");
        assert_eq!(failure_code(&e), Some(OUTDATED), "{e}");
    }
    let before = REFUSED.load(Relaxed);
    assert!((before + 1).is_power_of_two(), "the count of refusals stopped at {before}, not one below a power of two");

    let logged = Arc::new(ByThread::default());
    let sink: Arc<dyn LogSink> = logged.clone();
    let _restore = Restore(engram_observe::log::set_sink(Some(sink)));

    let newer = key + 1;
    t.begin().expect("BEGIN");
    other.query(&create(newer)).expect("the other session's node");
    let doomed = format!("MATCH (n:Item {{key: {newer}}}) DETACH DELETE n RETURN count(*) AS doomed_delete");
    assert_eq!(ints(&t.query(&doomed).expect("the delete")), [1], "the statement answers its row");
    let deleted_on = logged.threads(|l| ran(l, "doomed_delete"));
    assert_eq!(deleted_on.len(), 1, "one thread ran the delete: {deleted_on:?}");
    let (delete_thread, delete_name) = deleted_on[0].clone();

    // Both engine workers held, each by a read of its own.
    let mut slow = sending_slow_reads(served.addr, 2);
    let mut held = Vec::new();
    for _ in 0..200 {
        held = logged.threads(|l| ran(l, "held_worker"));
        if held.len() == 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(held.len(), 2, "the premise: each slow read began on a worker of its own: {held:?}");
    assert!(
        held.iter().all(|(_, name)| name.starts_with("engine-")),
        "the premise: the slow reads hold the engine workers: {held:?}"
    );
    assert!(
        held.iter().any(|(id, _)| *id == delete_thread),
        "the premise: the worker that ran the delete, {delete_name}, is one a slow read holds: {held:?}"
    );
    for (i, sock) in slow.iter_mut().enumerate() {
        assert!(unanswered(sock), "the premise: slow read {i} runs");
    }

    let e = t.commit().expect_err("the COMMIT, on another worker than the delete, is refused");
    assert_eq!(failure_code(&e), Some(OUTDATED), "{e}");
    assert_eq!(REFUSED.load(Relaxed) - before, 1, "one refusal counted");
    let committed_on = logged.threads(|l| l.contains("a commit was refused: its node "));
    assert_eq!(committed_on.len(), 1, "one thread refused the commit: {committed_on:?}");
    let (commit_thread, commit_name) = committed_on[0].clone();
    assert_ne!(
        commit_thread, delete_thread,
        "the COMMIT ran on {commit_name}, the thread that ran the delete ({delete_name})"
    );
    assert!(
        !held.iter().any(|(id, _)| *id == commit_thread),
        "the COMMIT ran on {commit_name}, which a slow read holds: {held:?}"
    );
    for (i, sock) in slow.iter_mut().enumerate() {
        assert!(unanswered(sock), "slow read {i} was answered: it did not hold its worker throughout");
    }

    // The slow reads' clients go away, and the workers are free again.
    drop(slow);
    assert_eq!(count(&mut other, newer), 1, "nothing was published: the node is still there");
    let retried = t
        .execute_write(NonZeroU32::new(2).expect("two"), |c, _| c.query(&delete(newer)))
        .expect("the retry commits");
    assert!(retried.refused.is_empty(), "the retry was refused: {:?}", retried.refused);
    assert_eq!(count(&mut other, newer), 0, "the retry deleted the node");
}
