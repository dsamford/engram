//! A property column let go of for room is counted where an operator can
//! read it (ledger L-2306).
//!
//! On a loaded server the property-column cache stood at its 512 MiB budget in a
//! third of sixteen hours of memory lines and lost about two hundred
//! columns at once each hour, when an application's hourly reads of a label
//! of 676,369 members brought three columns of 40 to 75 MB each. Every
//! column it pushed out was read again from its label by the next statement
//! that wanted it: the counts over another label took seconds each minute
//! where their columns answer in milliseconds. A statement's trace counted
//! the column let go, and no metric did.
//!
//! Held here: under a budget that holds one of two columns, the second
//! pushes the first out, the first is read again from its label, and the
//! exported count moves by one each time; with room for both, it does not
//! move.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use engram_cypher::{Value, parse_statement};
use engram_graph::counters::PROP_COLUMNS_LET_GO_FOR_ROOM as LET_GO;
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const KEPT: &str = "graph.property column kept";
const SERVED: &str = "graph.property column served";
const EVICTED: &str = "graph.property column evicted";

const SUM_P: &str = "MATCH (a:A) RETURN sum(a.p) AS s";
const SUM_Q: &str = "MATCH (a:A) RETURN sum(a.q) AS s";

fn traced(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, t) = engram_observe::with_trace(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, t.counters().clone())
}

fn count_of(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 4,000 :A with two integer properties: a column of either is charged
/// 160,000 bytes for its slots, and at most 10,240 for its room.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let q = parse_statement("UNWIND range(0, 3999) AS i CREATE (:A {p: i, q: i * 2})").expect("parse");
    run_query(&g, &q, BTreeMap::new()).expect("the corpus");
    g
}

/// The one test of this file: the count is the process's, so nothing else
/// in this binary moves it.
#[test]
fn a_column_pushed_out_by_another_is_counted_and_read_again() {
    // Room for both columns: nothing is let go.
    let g = corpus();
    let before = LET_GO.load(Ordering::Relaxed);
    let (p, c) = traced(&g, SUM_P);
    assert_eq!(count_of(&c, KEPT), 1, "{c:#?}");
    let (q, c) = traced(&g, SUM_Q);
    assert_eq!(count_of(&c, KEPT), 1, "{c:#?}");
    for (src, want) in [(SUM_P, &p), (SUM_Q, &q)] {
        let (rows, c) = traced(&g, src);
        assert_eq!(&rows, want);
        assert_eq!((count_of(&c, KEPT), count_of(&c, SERVED)), (0, 1), "{src}: {c:#?}");
    }
    assert_eq!(LET_GO.load(Ordering::Relaxed), before, "a column was let go with room for both");

    // Room for one: each column pushes the other out, and is read again
    // from the label when it is wanted.
    g.set_prop_column_budget(200_000);
    let before = LET_GO.load(Ordering::Relaxed);
    let mut let_go = 0;
    for round in 0..3 {
        for (src, want) in [(SUM_P, &p), (SUM_Q, &q)] {
            let (rows, c) = traced(&g, src);
            assert_eq!(&rows, want, "round {round}, {src}");
            let_go += count_of(&c, EVICTED);
            if round > 0 {
                assert_eq!(count_of(&c, KEPT), 1, "round {round}, {src}: not read again from the label: {c:#?}");
                assert_eq!(count_of(&c, EVICTED), 1, "round {round}, {src}: {c:#?}");
            }
        }
    }
    assert!(let_go >= 4, "the columns were not pushed out: {let_go}");
    assert_eq!(LET_GO.load(Ordering::Relaxed) - before, let_go, "the metric and the trace count apart");
}
