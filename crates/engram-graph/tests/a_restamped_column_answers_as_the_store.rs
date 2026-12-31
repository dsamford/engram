//! A cached property column that is carried past commits answers as the store
//! does, whatever changed what it holds.
//!
//! Each way the engine has of writing is made on two graphs, one that keeps
//! columns and carries them past commits (`Graph::set_prop_column_restamp`,
//! with the fold), and one that keeps none. A commit that has nothing to do
//! with the column follows, which would take a column the write left wrong
//! along, and both are asked the same. The column was served from the cache
//! before each write, and after each one a transaction made, or the test
//! fails.
//!
//! What a client sends, through a server:
//! `a_cached_column_answers_as_a_walk_after_every_way_to_write` in
//! `engram-server`. A node given the label inside a walk:
//! `a_walk_holds_its_ends_to_the_members_its_columns_were_read_beside`.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;

const SERVED: &str = "graph.property column served";

fn run(g: &Graph, src: &str) -> Rows {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
}

fn counted(g: &Graph, src: &str) -> (Rows, BTreeMap<String, u64>) {
    let (rows, c) = engram_observe::with_counters(|| run(g, src));
    (rows, c.into_iter().collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// `src` as the server runs a statement that writes: in a transaction of its own.
fn commit(g: &Graph, src: &str) {
    let (txn, ()) = g.with_autocommit_txn(g.open_txn(), || {
        run(g, src);
    });
    g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}"));
}

/// A graph as a server sets one up: the re-stamp and the fold on.
fn keeps_columns(g: &Graph) {
    g.set_prop_column_restamp(true);
    g.set_prop_column_fold(true);
}

#[derive(Clone, Copy)]
enum How {
    /// Each statement a transaction of its own.
    Commits,
    /// All of them one transaction.
    Together,
    /// All of them one transaction, rolled back.
    RolledBack,
    /// Outside any transaction.
    Direct,
    /// Outside any transaction, in bulk ingest.
    Bulk,
}

const PATHS: [(&str, How, &[&str]); 23] = [
    ("a property set", How::Commits, &["MATCH (a:Item {k: 7}) SET a.p = 900"]),
    ("a property removed", How::Commits, &["MATCH (a:Item {k: 8}) SET a.p = null"]),
    ("a map laid over a node", How::Commits, &["MATCH (a:Item {k: 9}) SET a = {k: 9}"]),
    ("a map added to a node", How::Commits, &["MATCH (a:Item {k: 67}) SET a += {p: 918, z: 1}"]),
    ("two properties set at once", How::Commits, &["MATCH (a:Item {k: 68}) SET a.p = 919, a.z = 1"]),
    ("a node emptied", How::Commits, &["MATCH (a:Item {k: 69}) SET a = {}"]),
    ("a node made", How::Commits, &["CREATE (:Item {k: 5001, p: 901})"]),
    ("a node deleted", How::Commits, &["MATCH (a:Item {k: 10}) DETACH DELETE a"]),
    ("a label added", How::Commits, &["MATCH (a:Spare {k: 9001}) SET a:Item"]),
    ("a label removed", How::Commits, &["MATCH (a:Item {k: 11}) REMOVE a:Item"]),
    (
        "left, written outside, joined again",
        How::Commits,
        &[
            "MATCH (a:Item:Kept {k: 12}) REMOVE a:Item",
            "MATCH (a:Item) RETURN sum(a.p)",
            "MATCH (a:Kept {k: 12}) SET a.p = 902",
            "MATCH (a:Kept {k: 12}) SET a:Item",
        ],
    ),
    (
        "written outside the label, then joined",
        How::Commits,
        &["MATCH (a:Spare {k: 9002}) SET a.p = 903", "MATCH (a:Spare {k: 9002}) SET a:Item"],
    ),
    (
        "twice in one transaction",
        How::Together,
        &["MATCH (a:Item {k: 13}) SET a.p = 904", "MATCH (a:Item {k: 13}) SET a.p = 905"],
    ),
    (
        "made and deleted in one transaction",
        How::Together,
        &["CREATE (:Item {k: 5002, p: 906})", "MATCH (a:Item {k: 5002}) DETACH DELETE a"],
    ),
    ("rolled back", How::RolledBack, &["MATCH (a:Item {k: 14}) SET a.p = 907", "CREATE (:Item {k: 5003, p: 908})"]),
    (
        "a MERGE's two arms",
        How::Commits,
        &["UNWIND [15, 5004] AS k MERGE (a:Item {k: k}) ON CREATE SET a.p = 909 ON MATCH SET a.p = 910"],
    ),
    (
        "a batch of CALL IN TRANSACTIONS",
        How::Commits,
        &["UNWIND range(20, 60) AS k CALL { WITH k MATCH (a:Item {k: k}) SET a.p = 911 } IN TRANSACTIONS OF 7 ROWS"],
    ),
    ("a direct write", How::Direct, &["MATCH (a:Item {k: 61}) SET a.p = 912"]),
    ("a direct create", How::Direct, &["CREATE (:Item {k: 5005, p: 913})"]),
    ("bulk ingest", How::Bulk, &["MATCH (a:Item {k: 62}) SET a.p = 914", "CREATE (:Item {k: 5006, p: 915})"]),
    (
        "a relationship and its property",
        How::Commits,
        &["MATCH (a:Item {k: 63}), (b:Item {k: 64}) CREATE (a)-[:LEADS_TO {p: 916}]->(b)"],
    ),
    ("an index built, then a write", How::Commits, &["MATCH (a:Item {k: 65}) SET a.p = 917"]),
    (
        "a vector procedure",
        How::Commits,
        &["MATCH (a:Item {k: 66}) CALL db.create.setNodeVectorProperty(a, 'p', [0.5, 0.25]) RETURN a.k"],
    ),
];

/// Reads a column answers. `sum` would refuse a vector, so the values are counted by group.
const READS: [&str; 4] = [
    "MATCH (a:Item) RETURN count(a) AS n, count(a.p) AS p",
    "MATCH (a:Item) WHERE a.p IS NOT NULL RETURN count(a) AS n",
    "MATCH (a:Item) WHERE a.p >= 900 RETURN count(a) AS n",
    "MATCH (a:Item) WITH a.p AS p, count(*) AS n RETURN p, n ORDER BY n, p",
];

fn corpus(columns: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if columns {
        keeps_columns(&g);
    } else {
        g.set_prop_column_budget(0);
        g.set_columnar_scans(false);
    }
    commit(&g, "UNWIND range(0, 1999) AS k CREATE (:Item {k: k, p: k % 50})");
    commit(&g, "MATCH (a:Item {k: 12}) SET a:Kept");
    commit(&g, "UNWIND [9001, 9002] AS k CREATE (:Spare {k: k, p: 1})");
    commit(&g, "CREATE (:Item {k: 4000, p: 3})");
    g
}

fn apply(g: &Graph, how: How, path: &[&str]) {
    match how {
        How::Commits => path.iter().for_each(|s| commit(g, s)),
        How::Together | How::RolledBack => {
            let (txn, ()) = g.with_txn(g.open_txn(), || {
                path.iter().for_each(|s| {
                    run(g, s);
                });
            });
            if matches!(how, How::Together) {
                g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {path:?}: {e:?}"));
            } else {
                g.rollback_owned(txn);
            }
        }
        How::Direct => path.iter().for_each(|s| {
            run(g, s);
        }),
        How::Bulk => {
            g.set_bulk_ingest(true).expect("bulk");
            path.iter().for_each(|s| {
                run(g, s);
            });
            g.set_bulk_ingest(false).expect("out of bulk");
        }
    }
}

#[test]
fn every_path_that_writes_leaves_the_column_answering_as_the_store() {
    let mut wrong = Vec::new();
    for (name, how, path) in PATHS {
        let (g, twin) = (corpus(true), corpus(false));
        if name.starts_with("an index") {
            for g in [&g, &twin] {
                run(g, "CREATE INDEX item_p FOR (a:Item) ON (a.p)");
            }
        }
        // Kept, and read again from the cache.
        for _ in 0..2 {
            READS.iter().for_each(|q| {
                run(&g, q);
            });
        }
        assert!(
            g.cached_prop_columns().iter().any(|(l, p, _)| l == "Item" && p == "p"),
            "the fixture: no column of Item.p is kept: {:?}",
            g.cached_prop_columns()
        );
        let before: u64 = READS.iter().map(|q| count(&counted(&g, q).1, SERVED)).sum();
        assert!(before > 0, "the fixture: {name}: no cached column was served before the write");
        for g in [&g, &twin] {
            apply(g, how, path);
            commit(g, "CREATE (:Elsewhere {z: 1})");
        }
        let mut served = 0;
        let mut same = true;
        for q in READS {
            let (got, c) = counted(&g, q);
            served += count(&c, SERVED);
            let right = run(&twin, q);
            if got != right {
                same = false;
                println!("  {name}: `{q}` answered {got:?}, the store {right:?}");
            }
        }
        println!("{name}: {}, columns served {served}", if same { "right" } else { "NOT as the store" });
        if !same {
            wrong.push(name);
        }
        // Outside a transaction a write may retire the column, and the read
        // then walks.
        assert!(
            served > 0 || matches!(how, How::Direct | How::Bulk),
            "{name}: the column was not carried past it: none was served after it"
        );
    }
    assert!(wrong.is_empty(), "a column answered otherwise than the store after: {wrong:?}");
}
