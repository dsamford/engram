#![allow(clippy::disallowed_methods)] // Another session's commit lands from a thread of its own.
//! A STATEMENT THAT ASKS AN EMBEDDING PROVIDER AT EACH RUN QUEUES NO LONGER
//! THAN ANY OTHER.
//!
//! A statement whose commit lost is run again in a queue, on the locks of what
//! it writes, and after 33 losses in that queue without it. One that asks a
//! provider gives the locks back first; an attempt that began with them and
//! lost is one of the 33 all the same.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Weak};

use engram_bolt::BoltServer;
use engram_bolt::counters::{AUTOCOMMIT_RERUNS, ESCALATED_LOSSES, ESCALATIONS};
use engram_bolt::packstream::encode_struct;
use engram_cypher::{Value, parse_any};
use engram_graph::embed::{EmbedError, Embedded, Embedder};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Bolt 5.4 alone, by the handshake every version of it takes.
const HANDSHAKE: [u8; 20] = [0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const RUN: u8 = 0x10;

fn message(tag: u8, fields: &[engram_bolt::Pack]) -> Vec<u8> {
    let mut payload = Vec::new();
    encode_struct(tag, fields, &mut payload).expect("encodes");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn direct(g: &Graph, q: &str) {
    run_stmt(g, &parse_any(q).expect("it parses"), BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
}

/// Whenever it is asked, another session changes the node first: the statement
/// that asks loses, and has another text to ask for when it is run again.
struct Overtaken {
    g: Weak<Graph>,
    asked: AtomicU64,
}

impl Embedder for Overtaken {
    fn embed(&self, texts: &[String], _space: Option<&str>) -> Result<Embedded, EmbedError> {
        let n = self.asked.fetch_add(1, SeqCst) + 1;
        let g = self.g.upgrade().expect("its graph is open");
        std::thread::scope(|s| {
            s.spawn(|| direct(&g, &format!("MATCH (n:Note {{id: 1}}) SET n.seen = {n}, n.text = 'text {n}'")));
        });
        Ok(Embedded { space: "s@1".into(), vectors: vec![vec![1.0]; texts.len()] })
    }
}

#[test]
fn a_statement_that_loses_each_time_it_asks_stops_queuing_at_the_bound() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    direct(&g, "CREATE (:Note {id: 1, seen: 0, text: 'text 0'})");
    let p = Arc::new(Overtaken { g: Arc::downgrade(&g), asked: AtomicU64::new(0) });
    g.set_embedder("p", Some(Arc::clone(&p) as Arc<dyn Embedder>));
    g.set_autocommit_retry_limit(40);

    let empty = || engram_bolt::Pack::Value(Value::Map(BTreeMap::new()));
    let mut s = BoltServer::shared(Arc::clone(&g));
    s.feed(&HANDSHAKE).expect("the handshake");
    for tag in [HELLO, LOGON] {
        s.feed(&message(tag, &[empty()])).expect("logged on");
    }
    let before = [&AUTOCOMMIT_RERUNS, &ESCALATIONS, &ESCALATED_LOSSES].map(|c| c.load(SeqCst));
    let q = "MATCH (n:Note {id: 1}) SET n.seen = -1 WITH n RETURN ai.text.embed(n.text, 'p') IS NULL AS missing";
    s.feed(&message(RUN, &[engram_bolt::Pack::Value(Value::Str(q.into())), empty(), empty()]))
        .expect("answered");
    let after = [&AUTOCOMMIT_RERUNS, &ESCALATIONS, &ESCALATED_LOSSES].map(|c| c.load(SeqCst));

    // THE CONTROL: it lost at every run, and asked at every one.
    assert_eq!(after[0] - before[0], 40, "it was not run again to its limit");
    assert_eq!(p.asked.load(SeqCst), 41, "it did not ask at every run");
    assert_eq!(after[1] - before[1], 33, "it went on queuing past the bound");
    assert_eq!(after[2] - before[2], 33, "a loss in the queue was not counted");
}
