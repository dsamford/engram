//! A writing clause that holds its start's label whole past the
//! transaction's restriction cap names its statement on a log line, paced
//! at one a minute a statement digest (ledger L-2521).
//!
//! The line names the statement by the digest the server's slow-statement
//! lines write, and the start's labels, so the shapes that pass the cap can
//! be told apart after a run, not only counted. The minute is the
//! statements' own clock, which their adapter stamps them with
//! (`StatementName::began_ms`): here the test stamps them. A second hold of
//! one digest within a minute of its line writes none; the next line of that
//! digest says how many it held since. Another digest has a line of its own.
//!
//! The log's sink is the process's: the one test here sets it, and puts it
//! back.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::stmt_memory::{StatementName, with_statement_name};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_observe::log::{Level, LogSink};
use engram_store::Store;

const SAID: &str = "a writing clause held its start's label whole past the transaction's restriction cap";

/// The lines written while it is the process's sink.
struct Lines(Mutex<Vec<String>>);

impl LogSink for Lines {
    fn log(&self, _level: Level, line: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line.to_string());
    }
}

/// Forty `Far`s, precision locking on.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    // Past the cap a label is held whole, as it is past the room for the
    // prints of values (ledger L-2770), which this does without filling.
    g.set_restrictions_cap_for_test(10_000);
    for i in 0..40i64 {
        let props = BTreeMap::from([
            ("id".to_string(), Value::Int(i)),
            ("key".to_string(), Value::Str(format!("k{i}"))),
        ]);
        g.create_node(&["Far".to_string()], &props).expect("a Far");
    }
    g.set_precision_locking(true);
    g
}

/// The statement, named by `digest` and stamped `began_ms`, in a transaction
/// of its own that is rolled back: its list of 10,002 values is more than
/// the transaction may register, so its walk holds `Far` whole.
fn hold(g: &Graph, digest: [u8; 8], began_ms: u64) {
    const SRC: &str = "MATCH (f:Far) WHERE f.key IN $list SET f.hit = 1 RETURN count(f) AS n";
    let list: Vec<Value> =
        (0..10_001).map(|k| Value::Str(format!("none-{k}"))).chain([Value::Str("k3".into())]).collect();
    let params = BTreeMap::from([("list".to_string(), Value::List(list.into()))]);
    let stmt = parse_any(SRC).expect("parse");
    let name = StatementName { conn: 7, text: Arc::from(SRC), began_ms, digest };
    with_statement_name(Some(Arc::new(name)), || {
        let (txn, r) = g.with_txn(g.open_txn(), || run_stmt(g, &stmt, params));
        r.unwrap_or_else(|e| panic!("the statement: {e}"));
        g.rollback_owned(txn);
    });
}

/// TWO HOLDS OF ONE DIGEST WITHIN A MINUTE WRITE ONE LINE, AND THE NEXT LINE
/// OF THAT DIGEST, A MINUTE ON, SAYS "(1 more since)". Another digest, in
/// the same minute, writes its own line.
#[test]
fn two_holds_of_one_digest_within_a_minute_write_one_line_and_its_next_line_counts_the_second() {
    let lines = Arc::new(Lines(Mutex::new(Vec::new())));
    let sink: Arc<dyn LogSink> = lines.clone();
    let was_sink = engram_observe::log::set_sink(Some(sink));
    let g = graph();
    let (one, other) = ([0x25, 0x21, 0x5a, 0x1d, 0, 0, 0, 0x01], [0x25, 0x21, 0x5a, 0x1d, 0, 0, 0, 0x02]);
    let t = 1_000_000_000;
    hold(&g, one, t);
    hold(&g, one, t + 10_000);
    hold(&g, other, t + 20_000);
    hold(&g, one, t + 70_000);
    engram_observe::log::set_sink(was_sink);

    let said = |digest: &str| -> Vec<String> {
        lines
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|l| l.contains(SAID) && l.contains(&format!("statement digest {digest}")))
            .cloned()
            .collect()
    };
    let one_lines = said("25215a1d00000001");
    let other_lines = said("25215a1d00000002");
    assert_eq!(one_lines.len(), 2, "one line, then one a minute on: {one_lines:#?}");
    assert!(one_lines[0].contains("labels: Far;"), "{}", one_lines[0]);
    assert!(!one_lines[0].contains("more since"), "{}", one_lines[0]);
    assert!(one_lines[1].ends_with("(1 more since)"), "{}", one_lines[1]);
    assert_eq!(other_lines.len(), 1, "another digest has its own line: {other_lines:#?}");
    assert!(!other_lines[0].contains("more since"), "{}", other_lines[0]);
}
