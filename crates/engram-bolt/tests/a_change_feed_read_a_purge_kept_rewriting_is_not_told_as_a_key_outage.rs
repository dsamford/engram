//! A change-feed read that a history purge rewrote the log under at every
//! attempt is refused as what it is — a read to run again — and not as a key
//! outage (ledger L-1555). The engine refused it with
//! `GraphError::Unavailable`, the variant of a key that cannot be produced,
//! and the session treats every such refusal as one: the client was told
//! "keys unavailable" with a reference to quote to the operator, and a
//! server filed the refusal on its log as a key custodian's answer. Nothing
//! of the keys was wrong.
//!
//! The rewrites are made deterministic with the change feed's chunk hook: at
//! each attempt, after the read's first chunk of the log, another graph's
//! write is superseded and a purge rewrites the log without the old version.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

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

/// Every reply in `bytes`, as (tag, its first field as a map).
fn replies(bytes: &[u8]) -> Vec<(u8, BTreeMap<String, Value>)> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes(bytes[at..at + 2].try_into().expect("2")) as usize;
        at += 2;
        if size == 0 {
            if !payload.is_empty() {
                let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                    panic!("a reply that is not a structure");
                };
                let m = match fields.into_iter().next().map(|f| f.into_value()) {
                    Some(Ok(Value::Map(m))) => m,
                    _ => BTreeMap::new(),
                };
                out.push((tag, m));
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

fn run_over_bolt(s: &mut BoltServer, q: &str) -> Vec<(u8, BTreeMap<String, Value>)> {
    let mut bytes = msg(RUN, vec![Pack::Value(Value::Str(q.into())), empty_map(), empty_map()]);
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    bytes.extend(msg(PULL, vec![Pack::Value(Value::Map(pull))]));
    replies(&s.feed(&bytes).expect("run+pull"))
}

fn run(g: &Graph, src: &str) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"));
}

fn text<'a>(m: &'a BTreeMap<String, Value>, k: &str) -> &'a str {
    match m.get(k) {
        Some(Value::Str(s)) => s,
        other => panic!("`{k}` is not a string: {other:?}"),
    }
}

/// Arm the chunk hook `left` times over: each time a read meets its first
/// chunk, another graph's write is superseded and a purge rewrites the log
/// without the old version, on a thread of its own, under no statement's
/// key view, as an administrator's purge runs.
fn rewrite_under_every_read(store: Store, other: Arc<Graph>, purges: Arc<AtomicUsize>, left: usize) {
    if left == 0 {
        return;
    }
    engram_graph::set_cdc_chunk_hook_for_test(Some(Box::new(move || {
        std::thread::scope(|s| {
            s.spawn(|| {
                run(&other, "MATCH (n:Q) SET n.i = n.i + 1");
                store.seal();
                store.compact_all();
                if store.purge_log_history().expect("the rewrite").is_some() {
                    purges.fetch_add(1, Ordering::Relaxed);
                }
            })
            .join()
            .expect("the purge");
        });
        rewrite_under_every_read(store, other, purges, left - 1);
    })));
}

#[test]
fn a_change_feed_read_a_purge_kept_rewriting_is_refused_as_that_and_not_as_keys_unavailable() {
    let dir = std::env::temp_dir().join(format!("engram-bolt-cdc-rewritten-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let store = Store::open_wal(&dir.join("engram.wal")).expect("open the data directory's log");
    let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    let other = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(2)));
    run(&g, "CREATE (:P {i: 1})");
    run(&other, "CREATE (:Q {i: 0})");
    let mut s = session(&g);

    let purges = Arc::new(AtomicUsize::new(0));
    rewrite_under_every_read(store.clone(), Arc::clone(&other), Arc::clone(&purges), 8);
    let r = run_over_bolt(&mut s, "CALL db.cdc.earliest() YIELD id RETURN id");
    engram_graph::set_cdc_chunk_hook_for_test(None);
    assert!(purges.load(Ordering::Relaxed) >= 3, "the fixture: a purge did not rewrite the log under each attempt");
    let failure = r.iter().find(|(t, _)| *t == FAILURE).unwrap_or_else(|| panic!("the read was answered: {r:?}"));
    let (code, said) = (text(&failure.1, "code"), text(&failure.1, "message"));
    assert!(
        !said.contains("keys unavailable") && code != "Neo.TransientError.General.DatabaseUnavailable",
        "a read a purge kept rewriting was told as a key outage: {code}: {said}"
    );
    assert!(said.contains("rewritten by a history purge"), "the refusal does not say why: {code}: {said}");
    // Retryable, as it is: the read run again answers.
    assert_eq!(code, "Neo.TransientError.Transaction.Outdated", "{said}");
    let reset = replies(&s.feed(&msg(0x0F, vec![])).expect("reset"));
    assert_eq!(reset.last().map(|r| r.0), Some(SUCCESS), "{reset:?}");
    let again = run_over_bolt(&mut s, "CALL db.cdc.earliest() YIELD id RETURN id");
    assert!(again.iter().all(|(t, _)| *t != FAILURE), "the read run again was refused: {again:?}");
    drop((s, g, other, store));
    let _ = std::fs::remove_dir_all(&dir);
}
