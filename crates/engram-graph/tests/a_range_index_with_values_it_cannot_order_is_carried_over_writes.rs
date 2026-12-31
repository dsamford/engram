//! A range index orders numbers, texts and temporal instants. A property may hold others beside
//! them: a boolean, a duration or a list, which is under a key with no order, and a list with a
//! NaN or a long one, which is under none. The index is carried over the graph's writes all the
//! same, answering as one built anew does.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const BUILT: &str = "graph.range index builds";
const FROM_ITS_GRAPH: &str = "graph.a view of a transaction's snapshot took a range index from its graph";

/// The values under no key of a range index.
const LEFT_OUT: [&str; 2] = ["[0.0 / 0.0]", "range(1, 300)"];

/// The values no range index orders, those under no key among them.
const UNORDERED: [&str; 6] = ["true", "duration('P1D')", "[1, 2]", "['a']", LEFT_OUT[0], LEFT_OUT[1]];

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}")).rows
}

/// `src` as one commit, its statements in order.
fn in_one_commit(g: &Graph, src: &[&str]) {
    let (txn, ()) = g.with_txn(g.open_txn(), || {
        for q in src {
            run(g, q);
        }
    });
    g.commit_owned(txn).expect("committed");
}

/// Three hundred crates whose weights are their numbers, `held` in the place of every fiftieth,
/// under a declared index; seven hundred more of no weight, so that the label is one worth a
/// seek; and fifty of another label.
fn crates(held: Option<&str>) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE INDEX crate_weight FOR (c:Crate) ON (c.weight)");
    run(&g, "UNWIND range(1, 300) AS i CREATE (:Crate {n: i, weight: i})");
    run(&g, "UNWIND range(1, 50) AS i CREATE (:Pallet {n: i, weight: i})");
    if let Some(v) = held {
        run(&g, &format!("MATCH (c:Crate) WHERE c.n % 50 = 0 SET c.weight = {v}"));
    }
    run(&g, "UNWIND range(1001, 1700) AS i CREATE (:Crate {n: i})");
    g
}

/// The index as a reader finds it now holds what one built from the store does: how often the
/// reader built it.
fn is_as_built(g: &Graph, after: &str) -> u64 {
    let (rows, t) = engram_observe::with_trace(|| g.range_index_rows_and_a_build_for_test("weight", Some("Crate")));
    let (held, built) = rows.expect("the declared index");
    assert_eq!(held, built, "after {after}: the index holds otherwise than one built anew");
    t.counters().get(BUILT).copied().unwrap_or(0)
}

/// The numbers of the crates a seek finds from `lo` up, and by each one's own weight.
fn found(g: &Graph, lo: i64) -> Vec<i64> {
    run(g, &format!("MATCH (c:Crate) WHERE c.weight >= {lo} RETURN c.n AS n ORDER BY n"))
        .into_iter()
        .map(|r| match r[0] {
            Value::Int(n) => n,
            ref other => panic!("{other:?}"),
        })
        .collect()
}

/// THE FIRST BUILD MEETS SUCH VALUES, and no write after it builds the index again: of another
/// crate, of one that holds one, of one that is made, deleted, given the label or relieved of it.
#[test]
fn an_index_built_over_such_values_is_carried_over_every_write() {
    for v in UNORDERED {
        let g = crates(Some(v));
        assert_eq!(is_as_built(&g, "the build"), 1, "the premise: the index is built once the values are there");
        let mut built = 0;
        for (i, q) in [
            "MATCH (c:Crate {n: 7}) SET c.weight = 1007",
            "MATCH (c:Crate {n: 50}) SET c.weight = 1050",
            "MATCH (c:Crate {n: 100}) REMOVE c.weight",
            "MATCH (c:Crate {n: 150}) DELETE c",
            "MATCH (c:Crate {n: 200}) REMOVE c:Crate",
            "MATCH (c:Crate {n: 8}) REMOVE c:Crate",
            "MATCH (p:Pallet {n: 3}) SET p:Crate",
            "CREATE (:Crate {n: 301, weight: 1301})",
            "MATCH (p:Pallet) WHERE p.n > 10 SET p.weight = p.weight + 1",
        ]
        .iter()
        .enumerate()
        {
            run(&g, q);
            built += is_as_built(&g, q);
            let other = format!("MATCH (c:Crate {{n: {}}}) SET c.weight = {v}", 20 + i);
            run(&g, &other);
            built += is_as_built(&g, &other);
        }
        assert_eq!(built, 0, "an index that holds {v} was built again after a write");
        assert_eq!(found(&g, 1_000), [7, 50, 301], "{v}");
    }
}

/// FROM ONE KIND TO THE OTHER AND BACK, in two commits and in one, by one statement and by
/// several, beside such a value held from the first build and beside none.
#[test]
fn a_value_that_goes_and_comes_back_is_found_where_it_is() {
    for held in [None, Some("duration('P9D')")] {
        for v in UNORDERED {
            let g = crates(held);
            is_as_built(&g, "the build");
            let to = |w: &str| format!("MATCH (c:Crate {{n: 11}}) SET c.weight = {w}");
            let in_two: Vec<String> = [v, "2011", v, "11", v, "2011"].iter().map(|w| to(w)).collect();
            for q in &in_two {
                run(&g, q);
                is_as_built(&g, q);
            }
            assert_eq!(found(&g, 2_000), [11], "{held:?} {v}: in two commits");
            // Away and back within one, to what it was and to another; and to end away.
            for (one, there) in [
                (vec![to(v), to("2011")], true),
                (vec![to("5"), to(v), to("2012")], true),
                (vec![to("3000"), to(v)], false),
                (vec![to("3000"), to(v), to("2013")], true),
                (vec![format!("MATCH (c:Crate {{n: 11}}) SET c.weight = {v} SET c.weight = 2014")], true),
                (vec![format!("MATCH (c:Crate {{n: 11}}) SET c.weight = 2015 SET c.weight = {v}")], false),
            ] {
                let one: Vec<&str> = one.iter().map(String::as_str).collect();
                in_one_commit(&g, &one);
                is_as_built(&g, &format!("{one:?} in one commit"));
                assert_eq!(found(&g, 2_000), if there { vec![11] } else { vec![] }, "{held:?} {v}: {one:?}");
            }
            // Several commits before anybody looks.
            for w in [v, "2016", v, "2017"] {
                run(&g, &to(w));
            }
            is_as_built(&g, "four commits unseen");
            assert_eq!(found(&g, 2_000), [11]);
        }
    }
}

/// A TRANSACTION'S OWN VIEW of its snapshot takes the index from its graph, which holds such
/// values and has moved among them since, and finds what stood at the snapshot.
#[test]
fn a_transactions_view_takes_the_index_with_such_values_from_its_graph() {
    for read_after_begin in [false, true] {
        let g = std::sync::Arc::new(crates(Some(LEFT_OUT[0])));
        is_as_built(&g, "the build");
        run(&g, "MATCH (c:Crate {n: 21}) SET c.weight = 2021");
        let (txn, at) = g.open_txn_at();
        run(&g, "MATCH (c:Crate {n: 21}) SET c.weight = false");
        run(&g, "MATCH (c:Crate {n: 50}) SET c.weight = 2050");
        run(&g, "MATCH (c:Crate {n: 22}) SET c.weight = 2022");
        if read_after_begin {
            assert_eq!(found(&g, 2_000), [22, 50]);
        }
        let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
        let (left_out, t) = engram_observe::with_trace(|| view.range_index_values_left_out_for_test("weight", Some("Crate")));
        let count = |k: &str| t.counters().get(k).copied().unwrap_or(0);
        assert_eq!((count(BUILT), count(FROM_ITS_GRAPH) > 0), (0, true), "the view built its index: {:?}", t.counters());
        assert!(left_out.expect("the declared index") > 0, "the view's index says that it holds every value");
        let seen = (found(&view, 2_000), found(&view, 299));
        assert_eq!(seen, (vec![21], vec![21, 299]), "the view answers otherwise than its snapshot stood");
        drop((view, hold));
        g.rollback_owned(txn);
        assert_eq!(found(&g, 2_000), [22, 50]);
    }
}

/// AN INDEX NEVER SAYS THAT IT HOLDS EVERY VALUE WHERE IT DOES NOT: built over none it leaves
/// out it says 0, and more once a write gives one, by a statement of its own, in a commit of
/// several, by a new node or by a label, and in the view of a transaction that began after it.
/// It may go on saying so when the value is gone. A write to another label's node tells it
/// nothing.
#[test]
fn an_index_says_when_it_has_come_to_hold_a_value_it_cannot_order() {
    let left_out = |g: &Graph| g.range_index_values_left_out_for_test("weight", Some("Crate")).expect("the declared index");
    for v in LEFT_OUT {
        for given in [
            format!("MATCH (c:Crate {{n: 11}}) SET c.weight = {v}"),
            format!("MATCH (c:Crate {{n: 11}}) SET c += {{weight: {v}, kind: 'x'}}"),
            format!("CREATE (:Crate {{n: 301, weight: {v}}})"),
            format!("MATCH (p:Pallet {{n: 3}}) SET p:Crate SET p.weight = {v}"),
            format!("MATCH (p:Pallet {{n: 3}}) SET p.weight = {v} SET p:Crate"),
        ] {
            let g = std::sync::Arc::new(crates(None));
            is_as_built(&g, "the build");
            run(&g, &format!("MATCH (p:Pallet {{n: 9}}) SET p.weight = {v}"));
            run(&g, "MATCH (c:Crate {n: 12}) REMOVE c.weight");
            assert_eq!(left_out(&g), 0, "a value of another label's, or none, was counted");
            in_one_commit(&g, &["MATCH (c:Crate {n: 13}) SET c.weight = 13", &given]);
            // Seen first by a transaction's view, then by the graph.
            let (txn, at) = g.open_txn_at();
            let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
            let (seen, t) = engram_observe::with_trace(|| left_out(&view));
            assert!(t.counters().get(FROM_ITS_GRAPH).copied().unwrap_or(0) > 0, "the premise: {:?}", t.counters());
            assert!(seen > 0, "a view's index says that it holds every value: {given}");
            drop((view, hold));
            g.rollback_owned(txn);
            assert!(left_out(&g) > 0, "the index says that it holds every value: {given}");
            run(&g, "MATCH (c:Crate {n: 14}) SET c.weight = 1014");
            assert_eq!(is_as_built(&g, &given), 0, "built again");
            assert!(left_out(&g) > 0, "the index says so no more after another write: {given}");
        }
    }
}
