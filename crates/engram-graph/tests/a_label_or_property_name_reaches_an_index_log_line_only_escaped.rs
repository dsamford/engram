//! A label or property name reaches an index's log line only escaped
//! (remediation gate G9).
//!
//! The lines an index cache writes — an index let go of, a build declined
//! under the memory ceiling — name the index by its label and property, as
//! they were minted. A backtick identifier takes every byte but a backtick,
//! and minting checks none of them, so a tenant with write access could
//! create a label or a property carrying a carriage return, a line feed and
//! an ESC sequence, have its index let go of or declined, and forge the
//! server's next log line. Each name is escaped on its way into the line.
//! The log writes every line as one physical line too (ledger L-1999), so
//! the label also carries a backslash, which the name's own escape doubles
//! and the log's leaves as it is: the name's escape is what this holds.
//!
//! The ceiling, the sampled memory and the log's sink are the process's:
//! the one test here sets them, and puts them back.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_statement};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_observe::log::{Level, LogSink};
use engram_store::Store;

#[path = "support/governor_sample.rs"]
mod governor_sample;

/// A label and a property each carrying a carriage return, a line feed, an
/// ESC sequence and the start of a forged line; the label a backslash too.
const LABEL: &str = "Forged\\b\r\n[engram-server] t=0 memory back to 0 MB\u{1b}[2K";
const PROP: &str = "p\n[engram-graph] let go of nothing\u{1b}[31m";
/// The undeclared range indexes a graph's cache keeps.
const AD_HOC_KEPT: usize = 256;

struct Lines(Mutex<Vec<String>>);

impl LogSink for Lines {
    fn log(&self, _level: Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

fn seek(g: &Graph, label: &str, prop: &str) -> Option<Vec<u64>> {
    g.index_probe_eq_scoped(prop, &Value::Int(1), None, Some(label)).expect("a seek")
}

#[test]
fn a_let_go_and_a_decline_name_a_planted_label_and_property_only_escaped() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let plain: Vec<String> = (0..AD_HOC_KEPT).map(|i| format!("u{i}")).collect();
    for i in 0..4i64 {
        let planted: BTreeMap<String, Value> = [(PROP.to_string(), Value::Int(i))].into_iter().collect();
        g.create_node(&[LABEL.to_string()], &planted).expect("a planted node");
        let m: BTreeMap<String, Value> = plain.iter().map(|p| (p.clone(), Value::Int(i))).collect();
        g.create_node(&["Plain".to_string()], &m).expect("a plain node");
    }
    // Read back, as any statement over the label renders it: the names this
    // graph has read back are what its lines name an index by.
    let q = parse_statement("MATCH (n) RETURN n").expect("parse");
    run_query(&g, &q, BTreeMap::new()).expect("read back");
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let sink = engram_observe::log::set_sink(Some(Arc::clone(&lines) as Arc<dyn LogSink>));
    // The planted index first, then as many undeclared ones as the cache
    // keeps: the planted one, asked for least recently, is let go of.
    let planted = seek(&g, LABEL, PROP);
    for p in &plain {
        let _ = seek(&g, "Plain", p);
    }
    // No room at all under the ceiling: the planted index's build is
    // declined.
    let was = MEMORY_MAX_MB.load(Relaxed);
    let taken = governor_sample::Taken::now();
    MEMORY_MAX_MB.store(100, Relaxed);
    governor_sample::sample(100, 0);
    let declined = seek(&g, LABEL, PROP);
    MEMORY_MAX_MB.store(was, Relaxed);
    drop(taken);
    engram_observe::log::set_sink(sink);
    let lines = std::mem::take(&mut *lines.0.lock().unwrap_or_else(|e| e.into_inner()));
    assert!(planted.is_some() && declined.is_none(), "the premise: {planted:?} {declined:?}");
    let ours: Vec<&String> = lines.iter().filter(|l| l.contains("Forged")).collect();
    assert!(
        ours.iter().any(|l| l.contains("let go of")) && ours.iter().any(|l| l.contains("did not build")),
        "the premise: a let-go line and a decline line name the planted index: {lines:?}"
    );
    for line in &ours {
        assert!(
            !line.chars().any(|c| c == '\r' || c == '\n' || c == '\u{1b}'),
            "a planted label or property name reached the log raw, forging its next line: {line:?}"
        );
    }
    // The name's own escape ran: its backslash is doubled, where the log's
    // escape of the line leaves a backslash as it is.
    assert!(
        ours.iter().all(|l| l.contains("Forged\\\\b")),
        "a planted label name reached the log raw, its backslash not escaped by the name's own escape: {ours:?}"
    );
}
