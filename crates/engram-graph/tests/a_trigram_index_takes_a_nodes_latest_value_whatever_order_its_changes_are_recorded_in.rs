#![allow(clippy::disallowed_methods)]
//! A trigram index caught up from its property's change log takes each
//! node's latest value by the write's own stamp, not the last one recorded
//! (ledger L-2182).
//!
//! A commit publishes its rows and then records its change-log entries. One
//! that records after a later commit has recorded its own is folded up to the
//! log's epoch (`ChangeLog::record`), so its entry lands after the later
//! commit's. The trigram catch-up took each node's last entry in the log's
//! order: the earlier value's trigrams won, and a `CONTAINS` of the value the
//! store held missed the node, the index being a candidate set the predicate
//! only narrows. Label memberships had the same defect (a sibling test, a
//! label change recorded after a later one); range indexes lost it at library
//! 317.

use std::collections::BTreeMap;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const PAUSE: Duration = Duration::from_secs(30);

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn txn(g: &Graph, src: &str) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let open = g.open_txn();
    let (open, answered) = g.with_txn(open, || run_stmt(g, &stmt, BTreeMap::new()));
    answered.unwrap_or_else(|e| panic!("run `{src}`: {e}"));
    g.commit_owned(open).expect("commit");
}

fn keys(g: &Graph, src: &str) -> Vec<i64> {
    rows(g, src)
        .into_iter()
        .map(|r| match r.first() {
            Some(Value::Int(k)) => *k,
            other => panic!("a key: {other:?}"),
        })
        .collect()
}

/// `first` commits and stands between its publish and its record while
/// `second` commits and records above it; then `first` records, after it.
fn record_out_of_order(g: &Arc<Graph>, first: &str, second: &str) {
    let (paused, wait_paused) = mpsc::channel::<()>();
    let (go, wait_go) = mpsc::channel::<()>();
    let wait_go = Mutex::new(wait_go);
    g.set_commit_record_hook_for_test(Some(Arc::new(move |_: &Graph| {
        let _ = paused.send(());
        let _ = wait_go.lock().expect("the receiver").recv_timeout(PAUSE);
    })));
    let writer = {
        let (g, first) = (Arc::clone(g), first.to_string());
        std::thread::spawn(move || txn(&g, &first))
    };
    wait_paused.recv_timeout(PAUSE).expect("the first commit reached its record");
    txn(g, second);
    let _ = go.send(());
    writer.join().expect("the first commit");
    g.set_commit_record_hook_for_test(None);
}

#[test]
fn a_value_set_by_a_later_commit_is_found_whatever_order_their_entries_are_recorded_in() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    rows(&g, "CREATE TRIGRAM INDEX doc_s FOR (d:Doc) ON (d.s)");
    rows(&g, "CREATE (:Doc {k: 1, s: 'quince'})");
    rows(&g, "UNWIND range(2, 2000) AS i CREATE (:Doc {k: i, s: 'grapefruit ' + toString(i)})");
    // The index is built and held, so the reads below catch it up from the
    // property's log rather than build it; enough documents that a selective
    // CONTAINS seeks it rather than scanning the label.
    assert_eq!(keys(&g, "MATCH (d:Doc) WHERE d.s CONTAINS 'uinc' RETURN d.k AS k"), vec![1]);

    // The first sets one value; the second, committed after it, another; the
    // first's entry is recorded last.
    record_out_of_order(&g, "MATCH (d:Doc {k: 1}) SET d.s = 'apricot'", "MATCH (d:Doc {k: 1}) SET d.s = 'blackberry'");

    assert_eq!(
        rows(&g, "MATCH (d:Doc {k: 1}) RETURN d.s AS s"),
        vec![vec![Value::Str("blackberry".into())]],
        "the store holds the later commit's value"
    );
    assert_eq!(
        keys(&g, "MATCH (d:Doc) WHERE d.s CONTAINS 'kberr' RETURN d.k AS k"),
        vec![1],
        "the trigram index lost the value the later commit set: the earlier one's entry, recorded last, won"
    );
    assert_eq!(keys(&g, "MATCH (d:Doc) WHERE d.s CONTAINS 'rico' RETURN d.k AS k"), Vec::<i64>::new());
}
