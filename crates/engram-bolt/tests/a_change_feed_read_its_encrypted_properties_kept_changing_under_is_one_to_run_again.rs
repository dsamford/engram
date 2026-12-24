//! A change-feed read the graph's encrypted properties changed under at every
//! attempt is refused as what it is — a read to run again — and not as a key
//! outage or a failed statement (ledger L-1803). A read decodes its whole walk
//! under one catalogue of the encrypted properties, the one every event's id
//! names, and is read again when the catalogue moved under it; one that moved
//! under every attempt is refused rather than answered under a catalogue that
//! no longer stands.
//!
//! The changes are made deterministic with the change feed's chunk hook: at
//! each attempt, after the read's first chunk of the log, a property is
//! shredded if it is not, and the shred is undone if it is — a change of
//! which properties the session may read, needing no key ring.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use engram_bolt::{BoltServer, Decoder, Pack};
use engram_crypto::column::Mode;
use engram_cypher::{Value, parse_any};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnPhase, Graph, run_stmt};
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

/// The catalogue that shreds `secret`: withheld from every session, and no
/// key ring needed to install it.
fn secret_shredded() -> ColumnCatalog {
    let mut cat = ColumnCatalog::default();
    cat.columns.insert(
        "secret".into(),
        ColumnDef { mode: Mode::Randomized, keys: Vec::new(), audit_reads: false, state: ColumnPhase::Shredded },
    );
    cat
}

/// Arm the chunk hook `left` times over: each time a read meets its first
/// chunk, `secret` is shredded if it is not, and the shred undone if it is.
fn change_the_columns_under_every_read(g: Arc<Graph>, changes: Arc<AtomicUsize>, left: usize) {
    if left == 0 {
        return;
    }
    engram_graph::set_cdc_chunk_hook_for_test(Some(Box::new(move || {
        let next = if changes.load(Ordering::SeqCst).is_multiple_of(2) { secret_shredded() } else { ColumnCatalog::default() };
        g.set_columns(next).expect("columns");
        changes.fetch_add(1, Ordering::SeqCst);
        change_the_columns_under_every_read(g, changes, left - 1);
    })));
}

#[test]
fn a_change_feed_read_its_encrypted_properties_kept_changing_under_is_refused_as_one_to_run_again() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    run(&g, "CREATE (:P {name: 'a', n: 0}), (:P {name: 'b', secret: 1})");
    let from = g.cdc_current().expect("current");
    run(&g, "MATCH (a:P {name: 'a'}) SET a.n = 1");
    run(&g, "MATCH (b:P {name: 'b'}) SET b.secret = 2");
    let query = format!("CALL db.cdc.query('{from}') YIELD id RETURN id");
    let mut s = session(&g);

    let changes = Arc::new(AtomicUsize::new(0));
    change_the_columns_under_every_read(Arc::clone(&g), Arc::clone(&changes), 8);
    let r = run_over_bolt(&mut s, &query);
    engram_graph::set_cdc_chunk_hook_for_test(None);
    let failure = r.iter().find(|(t, _)| *t == FAILURE).unwrap_or_else(|| {
        panic!("a read the encrypted properties changed under at every attempt was answered: {r:?}")
    });
    assert!(changes.load(Ordering::SeqCst) >= 3, "the fixture: the columns did not change under each attempt");
    let (code, said) = (text(&failure.1, "code"), text(&failure.1, "message"));
    assert!(
        !said.contains("keys unavailable") && code != "Neo.TransientError.General.DatabaseUnavailable",
        "a read the columns kept changing under was told as a key outage: {code}: {said}"
    );
    assert!(said.contains("encrypted properties changed"), "the refusal does not say why: {code}: {said}");
    // Retryable, as it is: the read run again, once they stand still, answers.
    assert_eq!(code, "Neo.TransientError.Transaction.Outdated", "{said}");
    g.set_columns(ColumnCatalog::default()).expect("columns");
    let reset = replies(&s.feed(&msg(0x0F, vec![])).expect("reset"));
    assert_eq!(reset.last().map(|r| r.0), Some(SUCCESS), "{reset:?}");
    let again = run_over_bolt(&mut s, &query);
    assert!(again.iter().all(|(t, _)| *t != FAILURE), "the read run again was refused: {again:?}");
}
