#![allow(clippy::disallowed_methods)]
//! A start answers before it builds its fulltext indexes (ledger L-2664).
//!
//! A start's warm built every declared fulltext index before the server
//! answered. The warm leaves them now, and the working set's thread builds
//! them once the server serves, before its columns. Held here: when the
//! host's start returns, ready to answer, no fulltext index is built; once a
//! connection is taken the index is built, and a search sent at once is
//! answered from it, waiting for its build where it is in flight.
//!
//! The server is configured as a deployment is: TLS, no development profile.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_bolt::Pack;
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::pki;

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
const IGNORED: u8 = 0x7E;
const FAILURE: u8 = 0x7F;

/// The search, its hits by `k`.
const SEARCH: &str = "CALL db.index.fulltext.queryNodes('docs', 'lantern') YIELD node RETURN node.k AS k";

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

/// RUN `query` and PULL everything, as one send.
fn run_and_pull(query: &str) -> Vec<u8> {
    let mut bytes = msg(0x10, vec![Pack::Value(Value::Str(query.into())), map(&[]), map(&[])]);
    bytes.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    bytes
}

/// The messages in `bytes`, a reply's chunks, de-chunked: each one's tag and
/// payload.
fn messages(bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let (mut out, mut payload, mut at) = (Vec::new(), Vec::new(), 0);
    while at + 2 <= bytes.len() {
        let size = usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]));
        at += 2;
        if size == 0 {
            if payload.len() >= 2 {
                out.push((payload[1], std::mem::take(&mut payload)));
            }
            continue;
        }
        let end = (at + size).min(bytes.len());
        payload.extend_from_slice(&bytes[at..end]);
        at = end;
    }
    out
}

fn ddl(g: &Graph, q: &str) {
    run_stmt(g, &parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
}

/// A START ANSWERS BEFORE IT BUILDS ITS FULLTEXT INDEXES, AND BUILDS THEM
/// ONCE IT SERVES. A store with a fulltext index declared over forty
/// documents; when the host's start returns no index is built; a search
/// sent on the first connection is answered with every document; and the
/// index is built.
#[test]
fn a_start_answers_before_it_builds_its_fulltext_indexes() {
    let store = Store::new();
    {
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        ddl(&g, "CREATE FULLTEXT INDEX docs FOR (d:Doc) ON EACH [d.text]");
        ddl(&g, "UNWIND range(1, 40) AS k CREATE (:Doc {k: k, text: 'lantern ' + toString(k)})");
    }
    let served = store.clone();
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = ServerConfig { security: Some(Arc::new(sec)), workers: 1, warm_caches: true, ..ServerConfig::default() };
    let host =
        Host::start(move || (served, Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("the server boots");
    let g = host.graphs().into_iter().find(|g| g.coordinate() == (Realm(1), Namespace(1))).expect("the served graph");
    // Ready to answer, serving nothing yet: no fulltext index is built.
    let built_at_answering = g.fulltext_index_stats("docs").is_some();
    let c = host.connect().expect("an in-process connection");
    // Send `bytes` and read until `summaries` summaries have come back: the
    // records among them counted, a failure named.
    let ask = |bytes: Vec<u8>, summaries: usize| -> Result<usize, String> {
        c.send(bytes).expect("sent");
        let mut got = Vec::new();
        loop {
            got.extend(c.recv_timeout(Duration::from_secs(60)).expect("answered"));
            let m = messages(&got);
            if let Some((_, p)) = m.iter().find(|(t, _)| *t == FAILURE) {
                return Err(String::from_utf8_lossy(p).into_owned());
            }
            if m.iter().filter(|(t, _)| matches!(*t, SUCCESS | IGNORED)).count() >= summaries {
                return Ok(m.iter().filter(|(t, _)| *t == RECORD).count());
            }
        }
    };
    c.send(DRIVER_HANDSHAKE.to_vec()).expect("sent");
    assert_eq!(c.recv_timeout(Duration::from_secs(60)).expect("answered").len(), 4, "the version");
    let searched = ask(msg(0x01, vec![map(&[("user_agent", Value::Str("fulltext-after-test/1".into()))])]), 1)
        .and_then(|_| ask(msg(0x6A, vec![map(&[("scheme", Value::Str("none".into()))])]), 1))
        .and_then(|_| ask(run_and_pull(SEARCH), 2));
    let began = Instant::now();
    let mut built = g.fulltext_index_stats("docs").is_some();
    while !built && began.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(50));
        built = g.fulltext_index_stats("docs").is_some();
    }
    drop(g);
    drop(c);
    let report = host.shutdown(Duration::from_secs(30));
    assert!(report.still_running.is_empty(), "the server did not stop: {report:?}");
    assert!(
        !built_at_answering,
        "a fulltext index was built before the server answered: its first statement waited on every index"
    );
    assert_eq!(searched, Ok(40), "the search sent as the server began serving was not answered with every document");
    assert!(built, "the fulltext index was not built once the server served");
}
