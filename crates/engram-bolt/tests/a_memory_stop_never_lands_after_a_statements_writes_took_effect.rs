#![allow(clippy::disallowed_methods)]
//! The memory ceiling refuses a statement at its start, before it has done
//! anything, as `Neo.TransientError.General.MemoryPoolOutOfMemoryError`,
//! which a driver's managed transaction runs again (ledger L-1966). It never
//! stops one part-way: a statement that runs another inside it
//! (`engram.snapshot.run`) has the inner one admitted as part of itself,
//! whatever the ceiling says by then. Refused there, a statement whose writes
//! had been published as it ran — serialisable autocommit off, as
//! `--bulk-ingest` sets it — would have been stopped after they took effect,
//! and only the rule for a statement refused once it took effect (ledger
//! L-1947) would have kept a driver from writing them twice.
//!
//! The ceiling is a process-wide flag the server's governor sets, so this
//! binary holds one test: set, it refuses every statement that starts.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use engram_bolt::{BoltServer, Decoder, Pack};
use engram_cypher::{Value, parse_statement};
use engram_graph::embed::{EmbedError, Embedded, Embedder};
use engram_graph::interp::MEMORY_CEILING_REACHED;
use engram_graph::{ColumnGrants, Graph, run_query};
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

fn text<'a>(m: &'a BTreeMap<String, Value>, k: &str) -> &'a str {
    match m.get(k) {
        Some(Value::Str(s)) => s,
        other => panic!("`{k}` is not a string: {other:?}"),
    }
}

/// How many rows `q`, a count run as a statement of its own, counts.
fn count(g: &Graph, q: &str) -> i64 {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    let rows = g
        .with_columns(&ColumnGrants::default(), || run_query(g, &stmt, BTreeMap::new()).map(|r| r.rows))
        .expect("keys")
        .0
        .unwrap_or_else(|e| panic!("{q}: {e}"));
    match rows.as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(n)] => *n,
            other => panic!("{q}: {other:?}"),
        },
        other => panic!("{q}: {other:?}"),
    }
}

/// The ceiling cleared, however the test ends.
struct Cleared;

impl Drop for Cleared {
    fn drop(&mut self) {
        MEMORY_CEILING_REACHED.store(false, Ordering::SeqCst);
    }
}

/// An embedding provider that answers, and as it does the server's governor
/// finds memory past the ceiling: a point inside a statement, after what it
/// wrote before it asked.
struct CeilingReachedAsItAnswers;

impl Embedder for CeilingReachedAsItAnswers {
    fn embed(&self, texts: &[String], _: Option<&str>) -> Result<Embedded, EmbedError> {
        MEMORY_CEILING_REACHED.store(true, Ordering::SeqCst);
        Ok(Embedded {
            space: "test@1".into(),
            vectors: texts.iter().map(|_| vec![1.0, 0.0]).collect(),
        })
    }
}

/// A statement that wrote, its write published as it ran, and that then
/// reaches an `engram.snapshot.run` once the ceiling is reached, is answered,
/// and wrote once: the statement the call runs is part of one admitted
/// already. The control: a statement that starts at the ceiling is refused
/// before it writes anything, as one to run again.
#[test]
fn a_writing_statement_whose_inner_statement_starts_at_the_memory_ceiling_is_answered_and_wrote_once() {
    let _cleared = Cleared;
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    g.set_serialisable_autocommit(false);
    let mut s = session(&g);
    let r = run_over_bolt(&mut s, "CREATE (:P {name: 'ann'})");
    assert_eq!(r[0].0, SUCCESS, "the fixture: {r:?}");
    let point = g.commit_point();

    // Once its CREATE has run, the statement asks a provider, and as it
    // answers the governor finds memory past the ceiling: every statement
    // that starts from then is refused.
    g.set_embedder("p", Some(Arc::new(CeilingReachedAsItAnswers)));
    let r = run_over_bolt(
        &mut s,
        &format!(
            "CREATE (:W) WITH ai.text.embed('text', 'p') AS v \
             CALL engram.snapshot.run('eg:{point}', 'MATCH (q:P) RETURN count(q) AS n') YIELD value \
             RETURN v IS NOT NULL AS embedded, value.n AS n"
        ),
    );
    assert!(MEMORY_CEILING_REACHED.load(Ordering::SeqCst), "the fixture: the ceiling was not reached mid-statement");
    MEMORY_CEILING_REACHED.store(false, Ordering::SeqCst);
    let wrote = count(&g, "MATCH (w:W) RETURN count(w)");
    if let Some((_, m)) = r.iter().find(|(t, _)| *t == FAILURE) {
        panic!(
            "a statement whose write was published was stopped part-way at the memory ceiling, by the statement \
             engram.snapshot.run runs inside it ({wrote} written): {}: {}",
            text(m, "code"),
            text(m, "message")
        );
    }
    assert_eq!(wrote, 1, "the statement wrote other than once");
    assert!(
        r.iter().any(|(t, _)| *t == SUCCESS) && r.len() >= 2,
        "the statement was not answered whole: {r:?}"
    );

    // The control: refused at its start, before its write, and told to run
    // again, as the memory ceiling always answers.
    MEMORY_CEILING_REACHED.store(true, Ordering::SeqCst);
    let r = run_over_bolt(&mut s, "CREATE (:Refused)");
    MEMORY_CEILING_REACHED.store(false, Ordering::SeqCst);
    let Some((_, m)) = r.iter().find(|(t, _)| *t == FAILURE) else {
        panic!("the premise: a statement that started at the ceiling was answered: {r:?}");
    };
    assert_eq!(text(m, "code"), "Neo.TransientError.General.MemoryPoolOutOfMemoryError", "{}", text(m, "message"));
    assert_eq!(count(&g, "MATCH (r:Refused) RETURN count(r)"), 0, "a statement refused at its start wrote");
}
