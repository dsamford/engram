//! A hop held to a set of its ends, those a constant key names or those carried
//! back from the hop after it, is held to its transaction's commit for what the
//! set was told of a node whose record it did not read.
//!
//! One transaction counts the paths between two nodes and writes the count;
//! another, on a thread of its own, commits a change between the count and its
//! commit. Where the change makes another count, the first commit is refused.
//! Where it changes nothing the count stands on, both commit.
//!
//! The ways to one more path or one fewer: the middle's label given, or taken; a
//! middle made; the end's label or key given, or taken; an end made. As one
//! statement, and as a read and a write of one transaction.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, GraphError, GraphTxn, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const FROM_ENDS: &str = "interp.hop's ends carried back from the known ends of the hop after it";
const FROM_A_TYPE: &str = "interp.hop's ends carried back from the nodes a sparse type leaves from";
const LABEL_WHOLE: &str = "interp.a hop's carried ends without their label were many: the label is held whole";

/// The paths, to one constant end.
const TO_ONE: &str = "MATCH (s:S {k: 1})<-[:AT]-(a:M)-[:INTO]->(:T {id: 't1'})";
/// The paths, by a type few relationships are of.
const BY_FEW: &str = "MATCH (s:S {k: 1})<-[:AT]-(a:M)-[:INTO]->(:T)";

fn go(g: &Graph, txn: GraphTxn, src: &str, counters: &mut BTreeMap<String, u64>) -> (GraphTxn, Vec<Vec<Value>>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let ((txn, r), c) = engram_observe::with_counters(|| g.with_txn(txn, || run_query(g, &q, BTreeMap::new())));
    for (name, n) in c {
        *counters.entry(name).or_default() += n;
    }
    (txn, r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows)
}

/// `src` in a transaction of its own, committed: its rows.
fn auto(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let (txn, rows) = go(g, g.open_txn(), src, &mut BTreeMap::new());
    g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}"));
    rows
}

/// `S {k: 1}` with an `AT` from each of six `M {k}`, `lacking` `N {k: 50..}`
/// and one `M {k: 40}`. A `INTO` to `T {id: 't1'}` from `M` 1, `M` 2 and every
/// `N`; from `M` 3 to `Z {id: 't1'}`; from `M` 4 to `T {id: 't4'}`. `M` 40 has
/// no `INTO`.
fn estate(precision: bool, lacking: i64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_precision_locking(precision);
    let index = engram_cypher::parse_any("CREATE INDEX t_id FOR (t:T) ON (t.id)").expect("parse the index");
    engram_graph::run_stmt(&g, &index, BTreeMap::new()).expect("the index");
    auto(&g, "CREATE (s:S {k: 1}), (:T {id: 't1'}), (:T {id: 't4'}), (:Z {id: 't1'}), (s)<-[:AT]-(:M {k: 40})");
    auto(&g, "MATCH (s:S) UNWIND range(1, 6) AS k CREATE (s)<-[:AT]-(:M {k: k})");
    auto(&g, &format!("MATCH (s:S) UNWIND range(50, {}) AS k CREATE (s)<-[:AT]-(:N {{k: k}})", 49 + lacking));
    auto(&g, "MATCH (a:M), (t:T {id: 't1'}) WHERE a.k IN [1, 2] CREATE (a)-[:INTO]->(t)");
    auto(&g, "MATCH (a:N), (t:T {id: 't1'}) CREATE (a)-[:INTO]->(t)");
    auto(&g, "MATCH (a:M {k: 3}), (z:Z) CREATE (a)-[:INTO]->(z)");
    auto(&g, "MATCH (a:M {k: 4}), (t:T {id: 't4'}) CREATE (a)-[:INTO]->(t)");
    g
}

/// The paths there are now. Grouped by nothing: where none is left it is 0, and
/// not no row.
fn counted(g: &Graph, paths: &str) -> i64 {
    match auto(g, &format!("{paths} RETURN count(a) AS n"))[0][0] {
        Value::Int(n) => n,
        ref other => panic!("no count: {other:?}"),
    }
}

/// `paths` counted and the count written in one transaction, in one statement
/// or two, `other` committed on another thread before its commit: whether the
/// commit was refused, the count it had found, and what it counted.
fn beside(g: &Graph, paths: &str, two: bool, other: &str) -> (bool, i64, BTreeMap<String, u64>) {
    let mut c = BTreeMap::new();
    let (txn, rows) = if two {
        let (txn, rows) = go(g, g.open_txn(), &format!("{paths} RETURN count(a) AS n"), &mut c);
        let Value::Int(n) = rows[0][0] else {
            panic!("no count: {rows:?}")
        };
        let (txn, _) = go(g, txn, &format!("MATCH (s:S {{k: 1}}) SET s.n = {n}"), &mut BTreeMap::new());
        (txn, rows)
    } else {
        go(g, g.open_txn(), &format!("{paths} WITH s, count(a) AS n SET s.n = n RETURN n"), &mut c)
    };
    let Value::Int(n) = rows[0][0] else {
        panic!("no count: {rows:?}")
    };
    std::thread::scope(|s| {
        s.spawn(|| {
            auto(g, other);
        });
    });
    match g.commit_owned(txn) {
        Ok(()) => (false, n, c),
        Err(GraphError::TxnConflict) => (true, n, c),
        Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
    }
}

/// Each way at once: the paths, the other's change, whether it is held with
/// precision locking off too (by the nodes read, no predicate), and the lane.
const WAYS: [(&str, &str, &str, bool, &str); 11] = [
    ("the middle's label given", TO_ONE, "MATCH (u:N {k: 50}) SET u:M", true, FROM_ENDS),
    ("the middle's label taken", TO_ONE, "MATCH (a:M {k: 1}) REMOVE a:M", true, FROM_ENDS),
    (
        "a middle made",
        TO_ONE,
        "MATCH (s:S {k: 1}), (t:T {id: 't1'}) CREATE (s)<-[:AT]-(:M {k: 60})-[:INTO]->(t)",
        false,
        FROM_ENDS,
    ),
    ("the end's label given", TO_ONE, "MATCH (z:Z) SET z:T", false, FROM_ENDS),
    ("the end's key given", TO_ONE, "MATCH (t:T {id: 't4'}) SET t.id = 't1'", false, FROM_ENDS),
    ("the end's label taken", TO_ONE, "MATCH (t:T {id: 't1'}) REMOVE t:T", true, FROM_ENDS),
    ("the end's key taken", TO_ONE, "MATCH (t:T {id: 't1'}) SET t.id = 't9'", true, FROM_ENDS),
    ("an end made", TO_ONE, "MATCH (a:M {k: 5}) CREATE (a)-[:INTO]->(:T {id: 't1'})", false, FROM_ENDS),
    ("the middle's label given, by a type", BY_FEW, "MATCH (u:N {k: 50}) SET u:M", true, FROM_A_TYPE),
    ("the middle's label taken, by a type", BY_FEW, "MATCH (a:M {k: 1}) REMOVE a:M", true, FROM_A_TYPE),
    ("a middle made, by a type", BY_FEW, "MATCH (s:S {k: 1}), (t:T {id: 't4'}) CREATE (s)<-[:AT]-(:M)-[:INTO]->(t)", false, FROM_A_TYPE),
];

#[test]
fn a_count_another_commit_makes_untrue_is_refused() {
    for (way, paths, other, by_reads, lane) in WAYS {
        for precision in [true, false] {
            if !precision && !by_reads {
                continue;
            }
            for two in [false, true] {
                let said = format!("{way}, precision locking {precision}, in two statements {two}");
                let g = estate(precision, 1);
                let (refused, n, c) = beside(&g, paths, two, other);
                assert!(c.get(lane).is_some_and(|n| *n > 0), "{said}: the hop was held to no set: {c:?}");
                assert!(refused, "{said}: the commit stood on a count of {n}");
                assert_ne!(counted(&g, paths), n, "{said}: the premise: the change makes another count");
            }
        }
    }
}

/// More nodes without the middle's label than are noted one by one.
#[test]
fn a_label_given_to_one_of_many_refuses_the_commit() {
    for precision in [true, false] {
        let g = estate(precision, 200);
        let (refused, n, c) = beside(&g, TO_ONE, false, "MATCH (u:N {k: 170}) SET u:M");
        assert_eq!(c.contains_key(LABEL_WHOLE), precision, "{c:?}");
        assert!(refused, "precision locking {precision}: many without the label: the commit stood on a count of {n}");
    }
}

/// What a set was not told of refuses nothing: another property of a middle, of
/// the end and of a node left out; a middle and an end made apart.
#[test]
fn a_change_the_count_does_not_stand_on_refuses_nothing() {
    for (way, other) in [
        ("a node left out", "MATCH (u:N {k: 50}) SET u.note = 1"),
        ("a middle", "MATCH (a:M {k: 1}) SET a.note = 1"),
        ("the end", "MATCH (t:T {id: 't1'}) SET t.note = 1"),
        ("a middle made apart", "CREATE (:M {k: 70})"),
        ("an end made apart", "CREATE (:T {id: 't8'})"),
        ("a middle with no hop to an end", "MATCH (a:M {k: 40}) SET a.note = 1"),
    ] {
        let g = estate(true, 1);
        let (refused, _, _) = beside(&g, TO_ONE, false, other);
        assert!(!refused, "{way}: a commit that changed nothing the count stands on refused it");
    }
}
