#![allow(clippy::disallowed_methods)]
//! A statement that has lost a race on a node queues on the node's lock and runs
//! again holding it. Its next commit may be older than the commit window, and be
//! refused or stopped as it walks the store (ledger L-2773): the lock is given
//! back at once, to whoever asks next, and so is its pin of the store's history.

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use engram_bolt::{BoltServer, Decoder, Pack, StatementRegistry};
use engram_cypher::Value;
use engram_graph::{Graph, run_query};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{Store, StoredValue};

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect()))
}

/// The tag of the first reply in `bytes`.
fn tag(bytes: &[u8]) -> u8 {
    let size = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    match Decoder::new(&bytes[2..2 + size]).decode() {
        Ok(Pack::Struct { tag, .. }) => tag,
        _ => panic!("no message in {bytes:?}"),
    }
}

fn prefix(realm: u32, kind: Kind) -> KeyPrefix {
    KeyPrefix {
        realm: Realm(realm),
        namespace: Namespace(1),
        kind,
        partition: Partition(0),
    }
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = engram_cypher::parse_statement(src).expect("parse");
    run_query(g, &q, Default::default()).unwrap_or_else(|e| panic!("run {src}: {e}")).rows
}

/// Whether the lock is had by asking once, as by one who will not wait.
fn free(store: &Store, node: &[u8]) -> bool {
    let asked = pin!(store.lock(&prefix(1, Kind::NODE), node));
    matches!(asked.poll(&mut Context::from_waker(Waker::noop())), Poll::Ready(_))
}

#[test]
fn a_statement_ended_in_its_commits_walk_leaves_its_locks_to_the_next() {
    const COUNTS: &str = "MATCH (n:Left {key: 1}) SET n.seen = n.seen + 1";
    for stopped in [false, true] {
        let store = Store::new();
        store.set_commit_window_capacity(10);
        let clock = Arc::new(AtomicU64::new(1_000_000));
        let c = Arc::clone(&clock);
        let statements = Arc::new(StatementRegistry::new(100, Arc::new(move || c.load(Relaxed))));
        let graph = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
        let labels = ["Left".to_string()];
        let props = [("key".to_string(), Value::Int(1)), ("seen".to_string(), Value::Int(0))].into_iter().collect();
        let node = graph.create_node(&labels, &props).expect("a node").to_be_bytes();
        graph.set_precision_locking(true);

        // Its first commit meets another's of the node, within the window. Its
        // second finds it older than the window, and holds the lock.
        let held = Arc::new(AtomicUsize::new(0));
        let commits = Arc::new(AtomicUsize::new(0));
        let (locks, count) = (Arc::clone(&held), Arc::clone(&commits));
        let (s, time, watchdog) = (store.clone(), Arc::clone(&clock), Arc::clone(&statements));
        let hook: Arc<Mutex<Option<engram_graph::MergeRaceHook>>> = Arc::default();
        let again = Arc::clone(&hook);
        let built = move |g: &Graph| {
            let n = count.fetch_add(1, Relaxed);
            if n >= 2 {
                return;
            }
            if n == 1 {
                locks.store(usize::from(!free(&s, &node)), Relaxed);
            }
            if n == 0 || !stopped {
                std::thread::scope(|t| {
                    t.spawn(|| {
                        run(g, COUNTS);
                    });
                });
            }
            if n == 1 {
                // Another's writes, from a thread of its own as those above are:
                // this one is the session's, and may write its own graph alone.
                std::thread::scope(|t| {
                    t.spawn(|| {
                        for i in 0..50u32 {
                            s.put(&prefix(2, Kind::KV), &i.to_be_bytes(), StoredValue::Plain(vec![1])).expect("put");
                        }
                    });
                });
                if stopped {
                    // The statement's time runs out as the commit walks.
                    let (time, watchdog) = (Arc::clone(&time), Arc::clone(&watchdog));
                    s.set_span_window_hook(Some(Arc::new(move || {
                        let now = time.fetch_add(1_000, Relaxed) + 1_000;
                        watchdog.sweep(now, now, None);
                    })));
                }
            }
            // Armed for one commit at a time.
            g.set_predicates_built_hook_for_test(again.lock().expect("the hook").clone());
        };
        *hook.lock().expect("the hook") = Some(Arc::new(built));
        graph.set_predicates_built_hook_for_test(hook.lock().expect("the hook").clone());

        let mut session = BoltServer::shared(Arc::clone(&graph));
        session.set_statements(Arc::clone(&statements));
        session.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
        for bytes in [msg(0x01, vec![map(&[])]), msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])])] {
            assert_eq!(tag(&session.feed(&bytes).expect("fed")), 0x70);
        }
        let ran = msg(0x10, vec![Pack::Value(Value::Str(COUNTS.into())), map(&[]), map(&[])]);
        let answered = tag(&session.feed(&ran).expect("fed"));
        store.set_span_window_hook(None);
        graph.set_predicates_built_hook_for_test(None);
        *hook.lock().expect("the hook") = None;

        assert_eq!(held.load(Relaxed), 1, "the premise: run again, it held the node's lock");
        assert!(free(&store, &node), "the lock is held still, stopped: {stopped}");
        assert_eq!(store.gc_watermark(), store.now_ts(), "its snapshot is pinned still, stopped: {stopped}");
        // Refused it runs once more and commits beside the two others; stopped it
        // is over, beside the one.
        assert_eq!(answered, if stopped { 0x7F } else { 0x70 });
        assert_eq!(commits.load(Relaxed), if stopped { 2 } else { 3 });
        let seen = run(&graph, "MATCH (n:Left {key: 1}) RETURN n.seen");
        assert_eq!(seen, vec![vec![Value::Int(if stopped { 1 } else { 3 })]]);
    }
}
