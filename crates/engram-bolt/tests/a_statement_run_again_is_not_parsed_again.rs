//! A statement run twice is parsed once (the remediation plan's P2, first
//! layer): sessions that share a `StatementCache` skip the parser for text any
//! of them has run before, and the answers are the ones a fresh parse gives.
//!
//! Parsing is a pure function of the text, so a cached statement is shared by
//! every session with no invalidation; the test drives two sessions, as two
//! driver connections would, and checks the cache's own count rather than a
//! process-wide counter another test could move.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_bolt::{BoltServer, Decoder, Pack};
use engram_cypher::StatementCache;
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
const FAILURE: u8 = 0x7F;
const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const RESET: u8 = 0x0F;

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

fn run(s: &mut BoltServer, q: &str) -> Vec<(u8, Vec<Pack>)> {
    let mut bytes = msg(
        RUN,
        vec![Pack::Value(Value::Str(q.into())), empty_map(), empty_map()],
    );
    let mut pull = BTreeMap::new();
    pull.insert("n".to_string(), Value::Int(-1));
    bytes.extend(msg(PULL, vec![Pack::Value(Value::Map(pull))]));
    replies(&s.feed(&bytes).expect("run+pull"))
}

fn ok(r: &[(u8, Vec<Pack>)], what: &str) {
    assert!(r.iter().all(|(t, _)| *t == SUCCESS || *t == RECORD), "{what}: {r:?}");
}


/// The records of one RUN, as rows.
fn rows(r: &[(u8, Vec<Pack>)]) -> Vec<Pack> {
    r.iter()
        .filter(|(t, _)| *t == RECORD)
        .flat_map(|(_, f)| f.iter().cloned())
        .collect()
}

#[test]
fn a_statement_run_again_by_any_session_is_not_parsed_again() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let cache = Arc::new(StatementCache::new(64, 1 << 20));
    let mut a = session(&g);
    let mut b = session(&g);
    let mut plain = session(&g);
    a.set_statement_cache(Some(Arc::clone(&cache)));
    b.set_statement_cache(Some(Arc::clone(&cache)));
    ok(&run(&mut a, "UNWIND range(1, 20) AS i CREATE (:N {i: i, sq: i * i})"), "load");
    let q = "MATCH (n:N) WHERE n.i % 3 = 0 RETURN n.i AS i, n.sq AS sq ORDER BY i";
    let first = run(&mut a, q);
    ok(&first, "first");
    let again = run(&mut b, q);
    ok(&again, "again");
    let fresh = run(&mut plain, q);
    assert_eq!(rows(&again), rows(&first));
    assert_eq!(rows(&fresh), rows(&first), "the cached statement answers as a fresh parse");
    assert_eq!(rows(&first).len(), 6);
    let s = cache.stats();
    assert_eq!((s.hits, s.misses, s.entries), (1, 2, 2), "{s:?}");
    // A syntax error is still a syntax error, and is not held.
    let bad = run(&mut a, "MATCH (n RETURN n");
    assert_eq!(bad[0].0, FAILURE);
    assert_eq!(cache.stats().entries, 2);
    ctl(&mut a, RESET);
    // Writes through a cached statement land each time it runs.
    let add = "CREATE (:M {k: 1})";
    ok(&run(&mut a, add), "add");
    ok(&run(&mut b, add), "add");
    ok(&run(&mut a, add), "add");
    let n = run(&mut plain, "MATCH (m:M) RETURN count(m) AS c");
    assert_eq!(rows(&n), vec![Pack::Value(Value::List(vec![Value::Int(3)].into()))]);
    assert_eq!(cache.stats().hits, 3);
}

#[test]
fn another_tenants_session_never_parses_from_this_tenants_entries() {
    // The cache is partitioned by (realm, namespace): a hit on a statement
    // another tenant ran would tell a client that tenant's activity,
    // literals and all. Asserted on the per-scope counters, not on timing.
    let mine = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    let theirs = Arc::new(Graph::new(Store::new(), Realm(2), Namespace(1)));
    let cache = Arc::new(StatementCache::new(64, 1 << 20));
    let mut a = session(&mine);
    let mut b = session(&theirs);
    a.set_statement_cache(Some(Arc::clone(&cache)));
    b.set_statement_cache(Some(Arc::clone(&cache)));
    let q = "MATCH (u:User {email: 'victim@example.com'}) RETURN u";
    ok(&run(&mut b, q), "theirs");
    ok(&run(&mut b, q), "theirs again");
    ok(&run(&mut a, q), "mine");
    assert_eq!((cache.stats_for((2, 1)).hits, cache.stats_for((2, 1)).misses), (1, 1));
    assert_eq!(
        (cache.stats_for((1, 1)).hits, cache.stats_for((1, 1)).misses),
        (0, 1),
        "my parse did not come from their entry"
    );
}
