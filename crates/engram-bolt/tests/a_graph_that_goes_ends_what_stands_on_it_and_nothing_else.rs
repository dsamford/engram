// Real threads: a statement that runs while its graph is dropped is the
// behaviour under test.
#![allow(clippy::disallowed_methods)]
//! A drop of a graph ends the statements and transactions on it: a result half read, an open
//! transaction, a pin, and a statement that hears no stop for a second. Beside each stands
//! the same on another graph, which notices nothing.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engram_bolt::{BoltServer, Decoder, GraphResolver, Pack, ResolveError, StatementRegistry};
use engram_cypher::Value;
use engram_graph::going::{What, begins};
use engram_graph::{Graph, MergeRaceHook};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DROPPED: Namespace = Namespace(1);
const KEPT: Namespace = Namespace(2);
const TERMINATED: &str = "Neo.ClientError.Transaction.Terminated";

const RUN: u8 = 0x10;
const BEGIN: u8 = 0x11;
const COMMIT: u8 = 0x12;
const PULL: u8 = 0x3F;
const RECORD: u8 = 0x71;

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

/// `(tag, fields)` for each message of a reply.
fn replies(bytes: &[u8]) -> Vec<(u8, Vec<Value>)> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
        at += 2;
        if size == 0 {
            if let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() {
                out.push((tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect()));
            }
            payload.clear();
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

struct Rig {
    store: Store,
    graphs: Vec<Arc<Graph>>,
    statements: Arc<StatementRegistry>,
    connections: AtomicU64,
}

fn rig() -> Rig {
    let store = Store::new();
    let graphs: Vec<Arc<Graph>> =
        [DROPPED, KEPT].into_iter().map(|ns| Arc::new(Graph::new(store.clone(), Realm(1), ns))).collect();
    let rig = Rig {
        store,
        graphs,
        statements: Arc::new(StatementRegistry::new(0, Arc::new(|| 5_000))),
        connections: AtomicU64::new(1),
    };
    for ns in [DROPPED, KEPT] {
        said(&mut session(&rig, ns), "UNWIND range(0, 3999) AS i CREATE (:A {i: i, p: 1})");
    }
    rig
}

/// A session on the graph of `ns`.
fn session(rig: &Rig, ns: Namespace) -> BoltServer {
    let graphs = rig.graphs.clone();
    let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
        graphs.iter().find(|g| g.coordinate() == (r, n)).cloned().ok_or(ResolveError::NotServed)
    });
    let mut s = BoltServer::routed(resolver, Arc::clone(&rig.graphs[0]));
    let id = rig.connections.fetch_add(1, Ordering::Relaxed);
    rig.statements.open(id);
    s.set_connection_id(id);
    s.set_statements(Arc::clone(&rig.statements));
    // Bolt 5.4 alone.
    s.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
    let hello = map(&[("realm", Value::Int(1)), ("namespace", Value::Int(i64::from(ns.0)))]);
    assert_eq!(replies(&s.feed(&msg(0x01, vec![hello])).expect("hello"))[0].0, 0x70, "HELLO");
    assert_eq!(replies(&s.feed(&msg(0x6A, vec![map(&[])])).expect("logon"))[0].0, 0x70, "LOGON");
    s
}

fn ask(s: &mut BoltServer, tag: u8, fields: Vec<Pack>) -> Vec<(u8, Vec<Value>)> {
    replies(&s.feed(&msg(tag, fields)).expect("fed"))
}

fn run(s: &mut BoltServer, q: &str) -> Vec<(u8, Vec<Value>)> {
    ask(s, RUN, vec![Pack::Value(Value::Str(q.into())), map(&[]), map(&[])])
}

fn pull(s: &mut BoltServer, n: i64) -> Vec<(u8, Vec<Value>)> {
    ask(s, PULL, vec![map(&[("n", Value::Int(n))])])
}

/// What `q` answers, whole.
fn said(s: &mut BoltServer, q: &str) -> Vec<(u8, Vec<Value>)> {
    let mut all = run(s, q);
    all.extend(pull(s, -1));
    all
}

fn records(said: &[(u8, Vec<Value>)]) -> usize {
    said.iter().filter(|(tag, _)| *tag == RECORD).count()
}

/// The code of the refusal among `said`.
fn refused(said: &[(u8, Vec<Value>)]) -> Option<String> {
    let (_, fields) = said.iter().find(|(tag, _)| *tag == 0x7F)?;
    match fields.first() {
        Some(Value::Map(m)) => match m.get("code") {
            Some(Value::Str(code)) => Some(code.to_string()),
            other => panic!("a failure's code is {other:?}"),
        },
        other => panic!("a failure of {other:?}"),
    }
}

/// A session of each kind on one graph.
struct Standing {
    reading: BoltServer,
    open: BoltServer,
}

fn standing(rig: &Rig, ns: Namespace) -> Standing {
    let mut reading = session(rig, ns);
    assert_eq!(run(&mut reading, "MATCH (a:A) RETURN a.i AS i")[0].0, 0x70);
    assert_eq!(records(&pull(&mut reading, 10)), 10, "the premise: a result half read");
    let mut open = session(rig, ns);
    assert_eq!(ask(&mut open, BEGIN, vec![map(&[])])[0].0, 0x70);
    assert_eq!(refused(&said(&mut open, "CREATE (:B)")), None);
    let mut pinning = session(rig, ns);
    let pinned = said(&mut pinning, "CALL engram.snapshot.pin('held', 60) YIELD name RETURN name");
    assert_eq!(records(&pinned), 1, "the premise: a pin: {pinned:?}");
    Standing { reading, open }
}

#[test]
fn what_stands_on_a_dropped_graph_ends_and_its_neighbour_notices_nothing() {
    let rig = rig();
    let (mut gone, mut kept) = (standing(&rig, DROPPED), standing(&rig, KEPT));
    // A statement on each, held for a second at a place where nothing hears a stop.
    let (reached, at_it) = channel();
    let (tell, told) = (Mutex::new(reached), Duration::from_secs(1));
    let deaf: MergeRaceHook = Arc::new(move |_: &Graph| {
        tell.lock().expect("told").send(()).expect("waited for");
        std::thread::sleep(told);
    });
    std::thread::scope(|scope| {
        let running: Vec<_> = rig
            .graphs
            .iter()
            .map(|g| {
                g.set_column_gather_hook_for_test(true, Some(Arc::clone(&deaf)));
                let mut s = session(&rig, g.namespace());
                scope.spawn(move || said(&mut s, "MATCH (a:A) RETURN sum(a.p) AS s"))
            })
            .collect();
        for _ in &rig.graphs {
            at_it.recv_timeout(Duration::from_secs(60)).expect("a statement reaches the place it is held at");
        }

        let what = What::Graph(Realm(1), DROPPED);
        let _going = begins(&rig.store, what);
        assert_eq!(rig.statements.end_on(what), 1, "one statement hears its stop late, and nothing else is left");
        let from = Instant::now();
        while rig.statements.end_on(what) > 0 {
            assert!(from.elapsed() < Duration::from_secs(60), "a stopped statement never ended");
            std::thread::sleep(Duration::from_millis(5));
        }
        let answers: Vec<_> = running.into_iter().map(|t| t.join().expect("a session")).collect();
        assert_eq!(
            (refused(&answers[0]).as_deref(), records(&answers[0])),
            (Some(TERMINATED), 0),
            "a statement that heard its stop late answered from a dropped graph"
        );
        assert_eq!((refused(&answers[1]), records(&answers[1])), (None, 1), "a statement on another graph was stopped");
    });

    let rest = pull(&mut gone.reading, -1);
    assert_eq!(
        (refused(&rest).as_deref(), records(&rest)),
        (Some(TERMINATED), 0),
        "a result was read on after its graph was dropped"
    );
    let rest = pull(&mut kept.reading, -1);
    assert_eq!((refused(&rest), records(&rest)), (None, 3_990), "a result of another graph was let go of");

    let committed = ask(&mut gone.open, COMMIT, Vec::new());
    assert_eq!(refused(&committed).as_deref(), Some(TERMINATED), "a transaction on a dropped graph was committed");
    let committed = ask(&mut kept.open, COMMIT, Vec::new());
    assert_eq!(refused(&committed), None, "a transaction on another graph was rolled back");
    let count = said(&mut session(&rig, KEPT), "MATCH (b:B) RETURN count(b) AS n");
    assert_eq!(
        count.iter().find(|(tag, _)| *tag == RECORD).map(|(_, f)| f.clone()),
        Some(vec![Value::List(vec![Value::Int(1)].into())])
    );

    let pins: Vec<usize> = rig.graphs.iter().map(|g| g.snapshots(0).len()).collect();
    assert_eq!(pins, [0, 1], "the pins of a dropped graph go, and no other's");
}

/// A session that names its transaction's graph with its next statement, and not with its COMMIT.
#[test]
fn a_statement_of_an_open_transaction_is_told_so_too() {
    let rig = rig();
    let mut gone = standing(&rig, DROPPED);
    let what = What::Graph(Realm(1), DROPPED);
    let _going = begins(&rig.store, what);
    assert_eq!(rig.statements.end_on(what), 0, "nothing that stands idle is waited for");
    let next = said(&mut gone.open, "RETURN 1 AS n");
    assert_eq!((refused(&next).as_deref(), records(&next)), (Some(TERMINATED), 0));
    let begun = ask(&mut session(&rig, DROPPED), BEGIN, vec![map(&[])]);
    assert_eq!(refused(&begun).as_deref(), Some(TERMINATED), "a transaction was opened on a dropped graph");
}
