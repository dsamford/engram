#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A seek of a declared key that finds nothing does not ask how many nodes
//! its label has (ledger L-2687).
//!
//! The size weighs what a seek found against a walk of the label, and nothing
//! found is never the wider. Each row of a batch MERGE of new keys asked, and
//! once the store's clock had moved, by another's commit or by a reservation
//! of ids of its own, the answer counted every row the batch had made again.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const COUNTED: &str = "graph.a count folded a transaction's rows into what it kept of them";
const SOUGHT: &str = "interp.anchored seek probed a declared scoped index";

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_stmt(g, &parse_any(q).expect("parse"), BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e:?}")).rows
}

fn commit(g: &Graph, q: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    g.begin_txn().expect("begin");
    let done = engram_observe::with_counters(|| run(g, q));
    g.commit_txn().expect("commit");
    done
}

/// `held` nodes `(:C {k: 'old<i>'})`, their key indexed or not. Ids are
/// reserved eight at a time, so a statement that makes many moves the store's
/// clock itself.
fn graph(indexed: bool, held: i64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_id_reservation(8);
    if indexed {
        run(&g, "CREATE INDEX c_k FOR (v:C) ON (v.k)");
    }
    commit(&g, &format!("UNWIND range(1, {held}) AS i CREATE (:C {{k: 'old' + toString(i), n: 0}})"));
    g
}

/// THE GAIN: no row a batch MERGE of new keys makes is counted while it runs.
#[test]
fn a_batch_merge_of_new_keys_counts_none_of_its_rows() {
    let g = graph(true, 300);
    let (_, c) = commit(&g, "UNWIND range(1, 400) AS i MERGE (v:C {k: 'new' + toString(i)}) SET v.n = i");
    let of = |k: &str| c.get(k).copied().unwrap_or(0);
    assert_eq!(of(SOUGHT), 400, "the fixture: a seek a row: {c:#?}");
    assert_eq!(of(COUNTED), 0, "a seek that found nothing counted its transaction's rows: {c:#?}");
    assert_eq!(run(&g, "MATCH (v:C) RETURN count(v)"), [vec![Value::Int(700)]]);
}

/// THE ANSWER is the walk's, which the same statements take with no index:
/// new keys, held keys, keys twice in a batch, a key another row of the
/// transaction made, deleted or changed, and a label the transaction emptied.
#[test]
fn a_merge_answers_and_leaves_what_the_labels_walk_does() {
    let batches: [&[&str]; 5] = [
        &["UNWIND ['a', 'old1', 'b', 'a', 'old1', 'c'] AS k MERGE (v:C {k: k}) ON CREATE SET v.n = 1 ON MATCH SET v.n = v.n + 10"],
        &["MATCH (v:C {k: 'old2'}) DELETE v", "UNWIND ['old2', 'old2', 'd'] AS k MERGE (v:C {k: k}) SET v.n = coalesce(v.n, 0) + 1"],
        &["MATCH (v:C {k: 'old3'}) SET v.k = 'moved'", "UNWIND ['old3', 'moved'] AS k MERGE (v:C {k: k}) SET v.n = coalesce(v.n, 0) + 5"],
        &["MATCH (v:C) DELETE v", "UNWIND ['old1', 'old1', 'e'] AS k MERGE (v:C {k: k}) SET v.n = coalesce(v.n, 0) + 1"],
        &["MATCH (v:C) REMOVE v:C", "UNWIND ['old1', 'old1', 'e'] AS k MERGE (v:C {k: k}) SET v.n = coalesce(v.n, 0) + 1"],
    ];
    for batch in batches {
        for held in [4, 600] {
            let left: Vec<Vec<Vec<Value>>> = [true, false]
                .into_iter()
                .map(|indexed| {
                    let g = graph(indexed, held);
                    g.begin_txn().expect("begin");
                    for q in batch {
                        run(&g, q);
                    }
                    let inside = run(&g, "MATCH (v:C) RETURN v.k, v.n ORDER BY v.k, v.n");
                    g.commit_txn().expect("commit");
                    let after = run(&g, "MATCH (v:C) RETURN v.k, v.n ORDER BY v.k, v.n");
                    assert_eq!(inside, after, "{batch:?} over {held}, indexed {indexed}");
                    after
                })
                .collect();
            assert_eq!(left[0], left[1], "{batch:?} over {held}: the seek's and the walk's");
        }
    }
}
