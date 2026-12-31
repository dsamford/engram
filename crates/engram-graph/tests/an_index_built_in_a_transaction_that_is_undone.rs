//! An index built inside a transaction that is then undone holds every node of its label.
//!
//! The build of a label's range, full-text or trigram index takes its nodes from the label's
//! committed members, whatever the transaction that asked for it has written, for it publishes
//! what it built into the slot every session shares. Taken as the running transaction sees the
//! label, a node it had deleted, or taken the label off, is not in the index: rolled back, the
//! node stands and the index goes on without it, judged current: a seek misses it, and a MERGE
//! makes a second.
//!
//! Each case: a transaction makes one write and then asks something that builds the index.
//! Another thread, a session of its own, asks for the node while the transaction is open and
//! once it is undone: by the seek, by a road that reads no index, and by a MERGE of its value.
//! Undone is a rollback, or a commit refused because another session wrote what it wrote.
//!
//! The controls: the index held before the transaction began, and the road with no index. A
//! case whose transaction built no index asks nothing, and is counted as a broken fixture.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, GraphTxn, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const RANGE: &str = "graph.range index builds";
const TERM: &str = "graph.term index built";
const TRIGRAM: &str = "graph.trigram index built";

type Counters = BTreeMap<String, u64>;

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
}

fn count(c: &Counters, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// `src` in `txn`, and what it counted.
fn within(g: &Graph, txn: GraphTxn, src: &str) -> (GraphTxn, Counters) {
    let (txn, c) = g.with_txn(txn, || engram_observe::with_counters(|| run(g, src)).1);
    (txn, c.into_iter().collect())
}

/// `src` as another session, on a thread of its own: the first column of its rows, in order.
/// `writes`: in a transaction of its own, committed.
fn elsewhere(g: &Graph, src: &str, writes: bool) -> Vec<String> {
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(16 << 20)
            .spawn_scoped(s, || {
                let rows = if writes {
                    let (txn, rows) = g.with_txn(g.open_txn(), || run(g, src));
                    g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}"));
                    rows
                } else {
                    run(g, src)
                };
                let mut out: Vec<String> = rows.iter().filter_map(|r| r.first()).map(|v| format!("{v:?}")).collect();
                out.sort();
                out
            })
            .expect("a thread")
            .join()
            .expect("the other session")
    })
}

fn ints(ns: &[i64]) -> Vec<String> {
    let mut out: Vec<String> = ns.iter().map(|n| format!("{:?}", Value::Int(*n))).collect();
    out.sort();
    out
}

/// 600 `:Item` of 5,402 nodes, under an eighth, so that a key with no declared index is sought by an index of
/// the label and not of the whole graph. `:Item` `k` has the code `c<k>` and the body
/// `word<k> all`. One `:Spare` node has a body of its own, and `:Tally` is what a commit is
/// refused for.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    elsewhere(&g, "UNWIND range(0, 4799) AS k CREATE (:Filler {z: k})", true);
    elsewhere(
        &g,
        "UNWIND range(0, 599) AS k CREATE (:Item {k: k, code: 'c' + toString(k), body: 'word' + toString(k) + ' all'})",
        true,
    );
    elsewhere(&g, "CREATE (:Spare {k: 9000, code: 'spare', body: 'sparrow all'})", true);
    elsewhere(&g, "CREATE (:Tally {n: 0})", true);
    g
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Undone {
    RolledBack,
    /// Another session writes what the transaction wrote, and its commit is refused.
    Refused,
}

/// Undo `txn`, which has written `:Tally`.
fn undo(g: &Graph, txn: GraphTxn, how: Undone) {
    match how {
        Undone::RolledBack => g.rollback_owned(txn),
        Undone::Refused => {
            elsewhere(g, "MATCH (t:Tally) SET t.n = t.n + 100", true);
            match g.commit_owned(txn) {
                Err(GraphError::TxnConflict) => {}
                other => panic!("the fixture: the commit was not refused: {other:?}"),
            }
        }
    }
}

#[derive(Default)]
struct Judged {
    wrong: Vec<String>,
    broken: Vec<String>,
}

impl Judged {
    fn say(&mut self, control: bool, name: &str, got: &[String], right: &[String]) {
        let ok = got == right;
        if !ok {
            let list = if control { &mut self.broken } else { &mut self.wrong };
            list.push(format!("{name}: {got:?} for {right:?}"));
        }
    }

    fn end(self) {
        assert!(self.broken.is_empty(), "a control came out wrong, or a case built no index: {:#?}", self.broken);
        assert!(self.wrong.is_empty(), "an index built in a transaction that was undone answers wrongly: {:#?}", self.wrong);
    }
}

/// What the transaction writes, the code then asked for, and the `k` of the nodes that hold it
/// once the transaction is undone.
const WRITES: [(&str, &str, &str, &[i64]); 4] = [
    ("a node deleted", "MATCH (a:Item) WHERE a.k = 7 DETACH DELETE a", "c7", &[7]),
    ("its label taken off", "MATCH (a:Item) WHERE a.k = 7 REMOVE a:Item", "c7", &[7]),
    ("its value changed", "MATCH (a:Item) WHERE a.k = 7 SET a.code = 'moved'", "c7", &[7]),
    ("a node made", "CREATE (:Item {k: 7000, code: 'made'})", "made", &[]),
];

/// What the transaction asks once it has written: it builds the index on `code`, looking for
/// a node it has not touched.
const BUILDS: [(&str, &str); 2] = [
    ("a MATCH", "MATCH (b:Item {code: 'c55'}) RETURN b.k"),
    ("a MERGE", "MERGE (b:Item {code: 'c55'}) RETURN b.k"),
];

#[test]
fn a_range_index_built_in_an_undone_transaction_holds_every_node_of_its_label() {
    let mut j = Judged::default();
    for declared in [true, false] {
        for held in [true, false] {
            for how in [Undone::RolledBack, Undone::Refused] {
                for (built_by, builds) in BUILDS {
                    for (what, write, code, ks) in WRITES {
                        let name = format!(
                            "{what}, {how:?}, built by {built_by}, {}, {}",
                            if declared { "declared" } else { "on demand" },
                            if held { "held before" } else { "built inside" }
                        );
                        let g = corpus();
                        if declared {
                            run(&g, "CREATE INDEX item_code FOR (n:Item) ON (n.code)");
                        }
                        if held {
                            elsewhere(&g, builds, true);
                        }
                        let (txn, _) = within(&g, g.open_txn(), "MATCH (t:Tally) SET t.n = 1");
                        let (txn, _) = within(&g, txn, write);
                        let (txn, c) = within(&g, txn, builds);
                        let built = count(&c, RANGE);
                        if (built > 0) == held {
                            j.broken.push(format!("{name}: the fixture, {built} built inside"));
                        }
                        // What another session finds by the seek, and by a road with no index.
                        let seek = format!("MATCH (n:Item {{code: '{code}'}}) RETURN n.k");
                        let walk = format!("MATCH (n:Item) WHERE properties(n).code = '{code}' RETURN n.k");
                        j.say(held, &format!("{name}, while it is open, the seek"), &elsewhere(&g, &seek, false), &ints(ks));
                        undo(&g, txn, how);
                        j.say(true, &format!("{name}, no index"), &elsewhere(&g, &walk, false), &ints(ks));
                        j.say(held, &format!("{name}, the seek"), &elsewhere(&g, &seek, false), &ints(ks));
                        elsewhere(&g, &format!("MERGE (n:Item {{code: '{code}'}}) ON CREATE SET n.k = -1"), true);
                        let left = format!("MATCH (n:Item) WHERE properties(n).code = '{code}' RETURN count(n)");
                        j.say(held, &format!("{name}, nodes a MERGE leaves"), &elsewhere(&g, &left, false), &ints(&[1]));
                    }
                }
            }
        }
    }
    j.end();
}

/// A full-text and a trigram index. A label ADDED and undone is asked too: a full-text index
/// that took the node in answers one that is no `:Item`.
#[test]
fn a_text_index_built_in_an_undone_transaction_holds_the_nodes_of_its_label() {
    let mut j = Judged::default();
    let writes: [(&str, &str, &str, &[i64]); 5] = [
        ("a node deleted", "MATCH (a:Item) WHERE a.k = 7 DETACH DELETE a", "word7", &[7]),
        ("its label taken off", "MATCH (a:Item) WHERE a.k = 7 REMOVE a:Item", "word7", &[7]),
        ("its value changed", "MATCH (a:Item) WHERE a.k = 7 SET a.body = 'moved all'", "word7", &[7]),
        ("a node made", "CREATE (:Item {k: 7000, body: 'newly all'})", "newly", &[]),
        ("the label put on another", "MATCH (s:Spare) SET s:Item", "sparrow", &[]),
    ];
    let kinds = [
        (
            "full-text",
            "CREATE FULLTEXT INDEX item_text FOR (n:Item) ON EACH [n.body]",
            TERM,
            "CALL db.index.fulltext.queryNodes('item_text', '$') YIELD node RETURN node.k",
        ),
        (
            "trigram",
            "CREATE TRIGRAM INDEX item_gram FOR (n:Item) ON (n.body)",
            TRIGRAM,
            // The body is `word7 all`: `word7 ` is not in `word70 all`.
            "MATCH (n:Item) WHERE n.body CONTAINS '$ ' RETURN n.k",
        ),
    ];
    for (kind, declare, counter, ask) in kinds {
        for held in [true, false] {
            for how in [Undone::RolledBack, Undone::Refused] {
                for (what, write, word, ks) in writes {
                    let name = format!("{kind}, {what}, {how:?}, {}", if held { "held before" } else { "built inside" });
                    let g = corpus();
                    run(&g, declare);
                    let builds = ask.replace('$', "word55");
                    if held {
                        elsewhere(&g, &builds, false);
                    }
                    let (txn, _) = within(&g, g.open_txn(), "MATCH (t:Tally) SET t.n = 1");
                    let (txn, _) = within(&g, txn, write);
                    let (txn, c) = within(&g, txn, &builds);
                    let built = count(&c, counter);
                    if (built > 0) == held {
                        j.broken.push(format!("{name}: the fixture, {built} built inside"));
                    }
                    let seek = ask.replace('$', word);
                    let walk = format!("MATCH (n:Item) WHERE properties(n).body = '{word} all' RETURN n.k");
                    j.say(held, &format!("{name}, while it is open, the search"), &elsewhere(&g, &seek, false), &ints(ks));
                    undo(&g, txn, how);
                    j.say(true, &format!("{name}, no index"), &elsewhere(&g, &walk, false), &ints(ks));
                    j.say(held, &format!("{name}, the search"), &elsewhere(&g, &seek, false), &ints(ks));
                }
            }
        }
    }
    j.end();
}
