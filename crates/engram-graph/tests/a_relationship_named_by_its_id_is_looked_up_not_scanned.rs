//! A relationship the WHERE names by its id is looked up by that id.
//!
//! A node has had an identity seek since the cutover (`Seed::ById`): `MATCH
//! (n) WHERE id(n) = $id` is one get. A relationship had none. `MATCH
//! ()-[r]->() WHERE id(r) = $id` — which is how the library's typed graph
//! operations read, update and delete a relationship they hold the id of —
//! drove from the relationship partition and tested every relationship in it
//! against the WHERE: O(every relationship) per call, and on a large graph
//! enough rows to meet the row budget.
//!
//! The record is keyed by its id (`Graph::rel`), so a single-hop pattern
//! whose WHERE pins its relationship by identity now starts from that one
//! record: the relationship is read, held to the pattern's types, direction,
//! property map and ends exactly as a relationship offered by the scan is,
//! and the whole WHERE still runs over the rows it yields. So the seek can
//! only skip relationships the WHERE would have rejected.
//!
//! This file holds the two halves of that. THE SEEK FIRES for the seekable
//! shape — a counter, and the number of relationship records read — and does
//! not fire for a shape it must leave alone. And THE ANSWER IS THE SCAN'S:
//! every statement is run twice, once as `id(r) = $id` and once as
//! `id(r) + 0 = $id`, which asks the same question in a form no seek
//! recognises, over every direction, a missing id, a relationship deleted or
//! created inside the same transaction, a type and a label the relationship
//! does not have, and a session that may not see it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{AccessScope, Graph, Visibility, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The counter the seek counts itself by.
const SOUGHT: &str = "interp.relationship sought by its id";
/// Every relationship record decoded in full, however it was reached.
const RELS_READ: &str = "graph.rels materialised in full";

/// A statement's rows, or how it was refused.
type Answer = Result<Vec<Vec<Value>>, String>;

fn ask(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> Answer {
    let stmt = parse_any(src).map_err(|e| format!("parse: {e}"))?;
    run_stmt(g, &stmt, params.clone()).map(|out| out.rows).map_err(|e| e.to_string())
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    ask(g, src, &BTreeMap::new()).unwrap_or_else(|e| panic!("`{src}`: {e}"))
}

fn counter(t: &engram_observe::Trace, name: &str) -> u64 {
    t.counters().get(name).copied().unwrap_or(0)
}

fn with(id: i64) -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("id".to_string(), Value::Int(id)),
        ("eid".to_string(), Value::Str(format!("r:{id}"))),
        ("f".to_string(), Value::Float(id as f64)),
    ])
}

/// Thirty nodes in three labels and eighty-odd relationships of three types:
/// a ring of `R`, chords of `S` with a weight, a pair of parallel edges, a
/// self-loop, and one relationship of a type nothing else has.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(0, 9) AS i CREATE (:A {k: i}), (:B {k: i}), (:C {k: i})");
    run(&g, "MATCH (a:A), (b:B) WHERE a.k = b.k CREATE (a)-[:R {w: a.k}]->(b)");
    run(&g, "MATCH (b:B), (c:C) WHERE b.k = c.k CREATE (b)-[:R {w: b.k}]->(c)");
    run(&g, "MATCH (c:C), (a:A) WHERE a.k = (c.k + 1) % 10 CREATE (c)-[:R {w: c.k}]->(a)");
    run(&g, "MATCH (a:A), (c:C) WHERE c.k = (a.k * 3) % 10 CREATE (a)-[:S {w: 1}]->(c)");
    run(&g, "MATCH (a:A), (c:C) WHERE c.k = (a.k * 7) % 10 CREATE (c)-[:S {w: 2}]->(a)");
    run(&g, "MATCH (a:A {k: 0}), (b:B {k: 0}) CREATE (a)-[:R {w: 100}]->(b), (b)-[:R {w: 101}]->(a)");
    run(&g, "MATCH (a:A {k: 5}) CREATE (a)-[:S {w: 5}]->(a)");
    run(&g, "MATCH (b:B {k: 9}), (c:C {k: 0}) CREATE (b)-[:ONCE {w: 9}]->(c)");
    g
}

/// The id of every relationship in `g`.
fn rel_ids(g: &Graph) -> Vec<i64> {
    run(g, "MATCH ()-[r]->() RETURN id(r) ORDER BY id(r)")
        .into_iter()
        .map(|row| match row[0] {
            Value::Int(id) => id,
            ref other => panic!("{other:?}"),
        })
        .collect()
}

/// The statements a relationship is asked for by its id in: `<test>` is the
/// identity test, written seekably or not. Each returns columns that tell one
/// binding from another, so that a wrong end, a missing orientation or a row
/// too many shows.
const READS: [&str; 30] = [
    // The three statements the typed graph operations run, as reads.
    "MATCH ()-[r]->() WHERE <test> RETURN r",
    "MATCH ()-[r]->() WHERE <test> RETURN id(r), type(r), r.w, id(startNode(r)), id(endNode(r))",
    // Each direction, anonymous ends and named ones.
    "MATCH ()<-[r]-() WHERE <test> RETURN id(r), type(r)",
    "MATCH ()-[r]-() WHERE <test> RETURN id(r), type(r)",
    "MATCH (a)-[r]->(b) WHERE <test> RETURN id(a), id(b), labels(a), labels(b), type(r)",
    "MATCH (a)<-[r]-(b) WHERE <test> RETURN id(a), id(b), labels(a), labels(b), type(r)",
    "MATCH (a)-[r]-(b) WHERE <test> RETURN id(a), id(b), a.k, b.k ORDER BY id(a), id(b)",
    "MATCH (a)-[r]->() WHERE <test> RETURN a",
    "MATCH ()-[r]->(b) WHERE <test> RETURN b",
    // One variable at both ends: only a self-loop.
    "MATCH (n)-[r]->(n) WHERE <test> RETURN id(n), id(r)",
    "MATCH (n)-[r]-(n) WHERE <test> RETURN id(n), id(r)",
    // The types the pattern wrote — one the relationship has, one it has not,
    // several, and one nothing has.
    "MATCH ()-[r:R]->() WHERE <test> RETURN id(r)",
    "MATCH ()-[r:S]->() WHERE <test> RETURN id(r)",
    "MATCH ()-[r:R|S]->() WHERE <test> RETURN id(r), type(r)",
    "MATCH ()-[r:Nope]->() WHERE <test> RETURN id(r)",
    // The labels and properties the pattern wrote on its ends.
    "MATCH (a:A)-[r]->(b:B) WHERE <test> RETURN id(a), id(b)",
    "MATCH (a:B)-[r]->(b) WHERE <test> RETURN id(a), id(b)",
    "MATCH (a)-[r]->(b:C) WHERE <test> RETURN id(a), id(b)",
    "MATCH (a:A)-[r]-(b) WHERE <test> RETURN id(a), id(b) ORDER BY id(a), id(b)",
    "MATCH (a {k: 0})-[r]->(b) WHERE <test> RETURN id(a), id(b)",
    "MATCH (a)-[r]->(b {k: 3}) WHERE <test> RETURN id(a), id(b)",
    "MATCH (a:A {k: 0})-[r:R]->(b:B {k: 0}) WHERE <test> RETURN id(a), id(b), r.w",
    // The relationship's own property map.
    "MATCH ()-[r {w: 1}]->() WHERE <test> RETURN id(r), r.w",
    "MATCH ()-[r:S {w: 2}]-() WHERE <test> RETURN id(r), r.w",
    // The rest of the WHERE.
    "MATCH (a)-[r]->(b) WHERE <test> AND r.w > 3 RETURN id(r), r.w",
    "MATCH (a)-[r]->(b) WHERE a.k <= b.k AND <test> AND type(r) <> 'S' RETURN id(r)",
    "MATCH (a)-[r]->(b) WHERE <test> AND EXISTS { (b)-[:R]->() } RETURN id(r)",
    // No match is a row of nulls to an OPTIONAL MATCH, and no row to a count.
    "OPTIONAL MATCH (a)-[r]->(b) WHERE <test> RETURN id(a), id(r), id(b)",
    "MATCH ()-[r]->() WHERE <test> RETURN count(r)",
    // The relationship carried on and matched again by its variable.
    "MATCH ()-[r]->() WHERE <test> WITH r MATCH (a)-[r]->(b) RETURN id(a), id(b), id(r)",
];

/// `src` with the identity test written so that the seek recognises it, and
/// so that nothing does: the same question, answered by the scan.
fn both_ways(src: &str) -> (String, String) {
    (src.replace("<test>", "id(r) = $id"), src.replace("<test>", "id(r) + 0 = $id"))
}

/// THE ANSWER IS THE SCAN'S, for every relationship in the graph, an id no
/// relationship has, and the id of a node (the two id spaces are separate).
#[test]
fn a_sought_relationship_answers_as_the_scan_does() {
    let g = graph();
    let mut ids = rel_ids(&g);
    assert!(ids.len() > 50, "the fixture has {} relationships", ids.len());
    let missing = ids.iter().max().expect("relationships") + 1_000;
    ids.push(missing);
    ids.push(-1);
    let mut answered = 0;
    for src in READS {
        let (sought, scanned) = both_ways(src);
        for &id in &ids {
            let by_seek = ask(&g, &sought, &with(id));
            let by_scan = ask(&g, &scanned, &with(id));
            assert_eq!(by_seek, by_scan, "`{sought}` with $id = {id}");
            answered += usize::from(by_seek.is_ok_and(|rows| !rows.is_empty()));
        }
    }
    assert!(answered > 500, "only {answered} of the questions had an answer: the comparison proves little");
    // The other spellings of the same test.
    for &id in &ids {
        let expected = ask(&g, "MATCH ()-[r]->() WHERE id(r) + 0 = $id RETURN id(r), type(r)", &with(id));
        for test in ["$id = id(r)", "elementId(r) = $eid", "$eid = elementId(r)", "id(r) = $id AND true"] {
            let src = format!("MATCH ()-[r]->() WHERE {test} RETURN id(r), type(r)");
            assert_eq!(ask(&g, &src, &with(id)), expected, "`{src}` with {id}");
        }
        // An id compared with something that is not an id: a float equal to
        // it IS equal to it; a string, or the element id against `id()`, is
        // not. Whatever the seek does with these, the answer is the scan's.
        for (test, same_question) in [
            ("id(r) = $f", "id(r) + 0 = $f"),
            ("id(r) = $eid", "id(r) + 0 = $eid"),
            ("elementId(r) = $id", "elementId(r) + '' = $id"),
            ("id(r) = null", "id(r) + 0 = null"),
        ] {
            let ask_it = |test: &str| ask(&g, &format!("MATCH ()-[r]->() WHERE {test} RETURN id(r)"), &with(id));
            assert_eq!(ask_it(test), ask_it(same_question), "`{test}` with {id}");
        }
    }
    // Ids that arrive in rows, one seek each.
    let all = BTreeMap::from([("ids".to_string(), Value::List(ids.iter().map(|i| Value::Int(*i)).collect::<Vec<_>>().into()))]);
    for (sought, scanned) in [
        (
            "UNWIND $ids AS i MATCH (a)-[r]->(b) WHERE id(r) = i RETURN i, id(a), id(b)",
            "UNWIND $ids AS i MATCH (a)-[r]->(b) WHERE id(r) + 0 = i RETURN i, id(a), id(b)",
        ),
        (
            "UNWIND $ids AS i OPTIONAL MATCH (a)-[r]-(b) WHERE id(r) = i RETURN i, id(a), id(b) ORDER BY i, id(a)",
            "UNWIND $ids AS i OPTIONAL MATCH (a)-[r]-(b) WHERE id(r) + 0 = i RETURN i, id(a), id(b) ORDER BY i, id(a)",
        ),
    ] {
        assert_eq!(ask(&g, sought, &all), ask(&g, scanned, &all), "`{sought}`");
    }
}

/// THE SEEK FIRES, and reads the one record: for each statement the typed
/// graph operations run, in each direction, with and without the pattern
/// constraining its ends.
#[test]
fn a_relationship_named_by_its_id_is_one_record_read() {
    let g = graph();
    let ids = rel_ids(&g);
    let relationships = ids.len() as u64;
    let id = ids[ids.len() / 2];
    for src in [
        "MATCH ()-[r]->() WHERE id(r) = $id RETURN r",
        "MATCH ()<-[r]-() WHERE id(r) = $id RETURN r",
        "MATCH ()-[r]-() WHERE id(r) = $id RETURN r",
        "MATCH (a)-[r]->(b) WHERE id(r) = $id RETURN a, r, b",
        "MATCH ()-[r]->() WHERE elementId(r) = $eid RETURN r",
        "MATCH (a:C)-[r:R]->(b:A) WHERE id(r) = $id RETURN r",
        "MATCH (a:A)-[r]->(b) WHERE id(r) = $id RETURN r",
        "MATCH ()-[r]->() WHERE id(r) = $id AND r.w >= 0 RETURN count(r)",
        "MATCH ()-[r]->() WHERE id(r) = $id SET r += {seen: true} RETURN count(r)",
        "MATCH ()-[r]->() WHERE id(r) = $id SET r.w = r.w RETURN count(r)",
    ] {
        let (rows, t) = engram_observe::with_trace(|| ask(&g, src, &with(id)));
        assert!(rows.is_ok(), "`{src}`: {rows:?}");
        assert!(counter(&t, SOUGHT) >= 1, "`{src}` did not seek: {:?}", t.counters());
        assert!(
            counter(&t, RELS_READ) <= 4,
            "`{src}` read {} of {relationships} relationship records",
            counter(&t, RELS_READ)
        );
    }
    // The delete, last: it is the statement the typed operations run.
    let doomed = ids[0];
    let delete = "MATCH ()-[r]->() WHERE id(r) = $id WITH r, id(r) AS was DELETE r RETURN count(was)";
    let (rows, t) = engram_observe::with_trace(|| ask(&g, delete, &with(doomed)));
    assert_eq!(rows, Ok(vec![vec![Value::Int(1)]]));
    assert!(counter(&t, SOUGHT) >= 1, "the delete did not seek: {:?}", t.counters());
    assert!(counter(&t, RELS_READ) <= 4, "the delete read {} relationship records", counter(&t, RELS_READ));
    assert_eq!(rel_ids(&g).len() as u64, relationships - 1);
    assert_eq!(ask(&g, delete, &with(doomed)), Ok(vec![vec![Value::Int(0)]]), "deleted: nothing to delete twice");
}

/// It does NOT fire for a shape it must leave alone — and those shapes are
/// answered as they always were.
#[test]
fn a_shape_the_seek_does_not_take_is_scanned_as_before() {
    let g = graph();
    let ids = rel_ids(&g);
    let id = ids[ids.len() / 2];
    // (the statement, the same question with the identity test hidden)
    let left_alone = [
        // Not an identity test on the relationship at all.
        "MATCH ()-[r]->() WHERE id(r) + 0 = $id RETURN id(r)",
        "MATCH ()-[r]->() WHERE id(r) >= $id AND id(r) <= $id RETURN id(r)",
        "MATCH ()-[r]->() WHERE id(r) IN [$id] RETURN id(r)",
        // Not a conjunct every row must pass.
        "MATCH ()-[r]->() WHERE id(r) = $id OR r.w = 100 RETURN id(r) ORDER BY id(r)",
        "MATCH ()-[r]->() WHERE NOT id(r) = $id RETURN count(r)",
        // The other side reads the pattern: there is no id to look up before
        // the pattern is matched.
        "MATCH (a)-[r]->(b) WHERE id(r) = b.k RETURN id(r) ORDER BY id(r)",
        "MATCH (a)-[r]->(b) WHERE id(r) = id(r) RETURN count(r)",
        // The identity of a NODE, which has its own seek.
        "MATCH (a)-[r]->(b) WHERE id(a) = $id RETURN id(r) ORDER BY id(r)",
        // Not one relationship: a variable-length hop binds a list.
        "MATCH ()-[r*1..2]->() WHERE size(r) = 1 AND id(r[0]) = $id RETURN count(*)",
        // No WHERE.
        "MATCH ()-[r:ONCE]->() RETURN id(r)",
    ];
    for src in left_alone {
        let (rows, t) = engram_observe::with_trace(|| ask(&g, src, &with(id)));
        assert!(rows.is_ok(), "`{src}`: {rows:?}");
        assert_eq!(counter(&t, SOUGHT), 0, "`{src}` sought a relationship by id: {:?}", t.counters());
    }
    // And the answers of the ones with a seekable twin are that twin's.
    assert_eq!(
        ask(&g, "MATCH ()-[r]->() WHERE id(r) IN [$id] RETURN id(r)", &with(id)),
        ask(&g, "MATCH ()-[r]->() WHERE id(r) = $id RETURN id(r)", &with(id))
    );
    assert_eq!(
        ask(&g, "MATCH ()-[r]->() WHERE id(r) >= $id AND id(r) <= $id RETURN id(r)", &with(id)),
        ask(&g, "MATCH ()-[r]->() WHERE id(r) = $id RETURN id(r)", &with(id))
    );
}

/// Inside a transaction the seek reads what the transaction has written: a
/// relationship it created is found, one it deleted is not, and one it
/// changed is read as changed — each as the scan reads them, and gone again
/// when the transaction is rolled back.
#[test]
fn a_sought_relationship_is_read_through_the_transaction_s_own_writes() {
    let g = graph();
    let before = rel_ids(&g);
    let (kept, doomed, changed) = (before[1], before[2], before[3]);
    let read = "MATCH (a)-[r]->(b) WHERE <test> RETURN id(a), id(b), type(r), r.w, r.touched";
    let agree = |g: &Graph, id: i64, what: &str| -> Vec<Vec<Value>> {
        let (sought, scanned) = both_ways(read);
        let by_seek = ask(g, &sought, &with(id));
        assert_eq!(by_seek, ask(g, &scanned, &with(id)), "{what}: relationship {id}");
        by_seek.unwrap_or_else(|e| panic!("{what}: {e}"))
    };
    let committed = agree(&g, kept, "before the transaction");

    g.begin_txn().expect("begin");
    // Deleted in the transaction, by the statement the typed operations run.
    let delete = "MATCH ()-[r]->() WHERE id(r) = $id WITH r, id(r) AS was DELETE r RETURN count(was)";
    assert_eq!(ask(&g, delete, &with(doomed)), Ok(vec![vec![Value::Int(1)]]));
    assert_eq!(agree(&g, doomed, "deleted in the transaction"), Vec::<Vec<Value>>::new());
    // Changed in the transaction.
    let touch = "MATCH ()-[r]->() WHERE id(r) = $id SET r += {touched: true} RETURN count(r)";
    assert_eq!(ask(&g, touch, &with(changed)), Ok(vec![vec![Value::Int(1)]]));
    assert_eq!(agree(&g, changed, "changed in the transaction")[0][4], Value::Bool(true));
    // Created in the transaction.
    let created = ask(
        &g,
        "MATCH (a:A {k: 1}), (c:C {k: 8}) CREATE (a)-[r:NEW {w: 77}]->(c) RETURN id(r)",
        &BTreeMap::new(),
    )
    .expect("create");
    let Value::Int(created) = created[0][0] else { panic!("{created:?}") };
    let found = agree(&g, created, "created in the transaction");
    assert_eq!(found.len(), 1);
    assert_eq!((&found[0][2], &found[0][3]), (&Value::Str("NEW".to_string()), &Value::Int(77)));
    // Untouched by it.
    assert_eq!(agree(&g, kept, "untouched by the transaction"), committed);
    // The seek is what read them, in the transaction as outside it.
    let (_, t) = engram_observe::with_trace(|| agree(&g, created, "created in the transaction"));
    assert!(counter(&t, SOUGHT) >= 1, "{:?}", t.counters());
    g.rollback_txn();

    // Rolled back: the deleted one is back, the created one never was, the
    // changed one is as it was.
    assert_eq!(agree(&g, doomed, "after the rollback").len(), 1);
    assert_eq!(agree(&g, created, "after the rollback"), Vec::<Vec<Value>>::new());
    assert_eq!(agree(&g, changed, "after the rollback")[0][4], Value::Null);
    assert_eq!(rel_ids(&g), before);

    // And committed: the same three, for good.
    g.begin_txn().expect("begin");
    assert_eq!(ask(&g, delete, &with(doomed)), Ok(vec![vec![Value::Int(1)]]));
    assert_eq!(ask(&g, touch, &with(changed)), Ok(vec![vec![Value::Int(1)]]));
    g.commit_txn().expect("commit");
    assert_eq!(agree(&g, doomed, "after the commit"), Vec::<Vec<Value>>::new());
    assert_eq!(agree(&g, changed, "after the commit")[0][4], Value::Bool(true));
    assert_eq!(rel_ids(&g).len(), before.len() - 1);
}

/// A session that may not see a relationship — its type is hidden from it,
/// or a node at one of its ends is — does not find it by naming its id, any
/// more than it finds it by scanning; and a property it may not read is not
/// read through the seek.
#[test]
fn a_sought_relationship_is_held_to_the_session_s_scope() {
    let g = graph();
    let ids = rel_ids(&g);
    let set = |xs: &[&str]| -> BTreeSet<String> { xs.iter().map(|s| s.to_string()).collect() };
    let scope = |hidden_labels: &[&str], hidden_types: &[&str], denied: &[&str]| {
        Arc::new(AccessScope {
            labels: Visibility { only: None, hidden: set(hidden_labels) },
            types: Visibility { only: None, hidden: set(hidden_types) },
            denied_props: set(denied),
        })
    };
    let scopes = [
        ("no S relationships", scope(&[], &["S"], &[])),
        ("no C nodes", scope(&["C"], &[], &[])),
        ("neither, and no weights", scope(&["B"], &["ONCE"], &["w"])),
    ];
    let under = |s: &Arc<AccessScope>, src: &str, id: i64| -> Answer {
        with_access(Some(s.clone()), || ask(&g, src, &with(id)))
    };
    let questions = [
        "MATCH ()-[r]->() WHERE <test> RETURN id(r), type(r)",
        "MATCH (a)-[r]-(b) WHERE <test> RETURN id(a), id(b), labels(a), labels(b) ORDER BY id(a)",
        "MATCH (a)-[r]->(b) WHERE <test> RETURN r.w",
        "MATCH ()-[r]->() WHERE <test> RETURN count(r)",
        "MATCH ()-[r:S]->() WHERE <test> RETURN id(r)",
    ];
    let mut hidden = 0;
    for (what, s) in &scopes {
        for src in questions {
            let (sought, scanned) = both_ways(src);
            for &id in &ids {
                let by_seek = under(s, &sought, id);
                assert_eq!(by_seek, under(s, &scanned, id), "{what}: `{sought}` with {id}");
                // What the open session sees and this one does not.
                if src.ends_with("RETURN id(r), type(r)") {
                    let open = ask(&g, &sought, &with(id)).expect("answered");
                    hidden += usize::from(open.len() == 1 && by_seek == Ok(Vec::new()));
                }
            }
        }
        // The seek is what answered the restricted session too.
        let (sought, _) = both_ways(questions[0]);
        let (_, t) = engram_observe::with_trace(|| under(s, &sought, ids[0]));
        assert!(counter(&t, SOUGHT) >= 1, "{what}: {:?}", t.counters());
    }
    assert!(hidden >= 30, "only {hidden} relationships were hidden from a scope: the scopes hide little");
}

/// The NODE seek the relationship one is modelled on (`Seed::ById`) is held
/// to the same rule, and was not: it took whatever the other side of
/// `id(n) = <expr>` evaluated to as the last word. Found while the
/// relationship seek was being held to the scan, 2026-10-01:
///
/// * `MATCH (n) WHERE id(n) = 5.0` answered NOTHING, where the scan answers
///   node 5 — an integer is equal to the float of the same value;
/// * `MATCH (a:A)-[r]->(b) WHERE id(a) = b.k` was REFUSED (`variable b is
///   not in scope`), where the scan answers: the other side read a variable
///   the same pattern binds, which cannot be an id to look up beforehand.
#[test]
fn a_sought_node_answers_as_the_scan_does() {
    let g = graph();
    let nodes: Vec<i64> = run(&g, "MATCH (n) RETURN id(n) ORDER BY id(n)")
        .into_iter()
        .map(|row| match row[0] {
            Value::Int(id) => id,
            ref other => panic!("{other:?}"),
        })
        .collect();
    let questions = [
        "MATCH (n) WHERE <test> = $id RETURN id(n), labels(n), n.k",
        "MATCH (n) WHERE <test> = $f RETURN id(n), labels(n), n.k",
        "MATCH (n:A) WHERE <test> = $f RETURN count(n)",
        "MATCH (n)-[r]->(m) WHERE <test> = $f RETURN id(r), id(m) ORDER BY id(r)",
        "MATCH (n) WHERE <test> = $id + 0.5 RETURN count(n)",
        "MATCH (n) WHERE <test> = toString($id) RETURN count(n)",
        "MATCH (n) WHERE <test> = null RETURN count(n)",
        // The other side reads the pattern itself.
        "MATCH (n:A)-[r]->(b) WHERE <test> = b.k RETURN n.k, b.k ORDER BY n.k, b.k",
        "MATCH (n)-[r]->(b) WHERE <test> = id(b) RETURN id(r) ORDER BY id(r)",
        "MATCH (n:C)-[r]->(b) WHERE <test> = id(b) - 1 RETURN id(n), id(b) ORDER BY id(n)",
    ];
    for src in questions {
        for &id in nodes.iter().chain([&-1, &1_000_000]) {
            let sought = ask(&g, &src.replace("<test>", "id(n)"), &with(id));
            let scanned = ask(&g, &src.replace("<test>", "id(n) + 0"), &with(id));
            assert_eq!(sought, scanned, "`{src}` with $id = {id}");
        }
    }
    // Nothing above was answered by refusing: the questions have answers.
    let whole = ask(&g, "MATCH (n) WHERE id(n) = $f RETURN id(n)", &with(nodes[7]));
    assert_eq!(whole, Ok(vec![vec![Value::Int(nodes[7])]]));
}

/// A relationship of ANOTHER namespace is sought in that namespace: an arm
/// that begins `USE NAMESPACE` runs whole on the graph it names, and the id
/// it is given is that graph's. Two corpora over one store whose relationship
/// ids collide, so that a seek on the wrong graph would answer with the other
/// corpus's relationship rather than with nothing.
#[test]
fn a_relationship_of_another_namespace_is_sought_in_that_namespace() {
    use engram_graph::{ColumnGrants, Federation, FederationView, Source, with_federation};
    let (tenant_at, system_at) = ((Realm(7), Namespace(1)), (Realm(0), Namespace(5)));
    let store = Store::new();
    let tenant = Graph::new(store.clone(), tenant_at.0, tenant_at.1);
    let system = Arc::new(Graph::new(store, system_at.0, system_at.1));
    run(&system, "UNWIND range(0, 5) AS i CREATE (:Caraway {code: i})-[:TREATS {of: \"system\", n: i}]->(:Ill {code: i})");
    run(&tenant, "UNWIND range(0, 5) AS i CREATE (:Islet {code: i})-[:TAKES {of: \"tenant\", n: i}]->(:Pill {code: i})");
    let ids = rel_ids(&tenant);
    assert_eq!(ids, rel_ids(&system), "the corpora are built to collide");
    let fed = Arc::new(
        Federation::new(
            FederationView::Overlay { primary: tenant_at, system: vec![system_at].into() },
            vec![Source::new(Arc::clone(&system), ColumnGrants::default())],
        )
        .expect("the view names its source"),
    );
    let questions = [
        // In the other namespace, through a subquery and as a whole statement.
        "CALL { USE NAMESPACE 5 MATCH (a)-[r]->(b) WHERE <test> RETURN a.code AS a, type(r) AS t, r.of AS of, r.n AS n } RETURN a, t, of, n",
        "USE NAMESPACE 5 MATCH (a)-[r]-(b) WHERE <test> RETURN a.code, type(r), r.of, labels(b) ORDER BY labels(b)",
        "USE NAMESPACE 5 MATCH ()-[r:TAKES]->() WHERE <test> RETURN count(r)",
        // And in this one, with the federation installed.
        "MATCH (a)-[r]->(b) WHERE <test> RETURN a.code, type(r), r.of, r.n",
        "MATCH ()-[r:TREATS]->() WHERE <test> RETURN count(r)",
    ];
    let mut of_the_system = 0;
    for src in questions {
        let (sought, scanned) = both_ways(src);
        for &id in ids.iter().chain([&999]) {
            let by_seek = with_federation(Some(Arc::clone(&fed)), || ask(&tenant, &sought, &with(id)));
            let by_scan = with_federation(Some(Arc::clone(&fed)), || ask(&tenant, &scanned, &with(id)));
            assert_eq!(by_seek, by_scan, "`{sought}` with $id = {id}");
            let rows = by_seek.unwrap_or_else(|e| panic!("`{sought}`: {e}"));
            of_the_system += rows.iter().filter(|row| row.contains(&Value::Str("system".to_string()))).count();
            // Each namespace answers with its own relationship of that id.
            let the_other_corpus = if src.contains("USE NAMESPACE") { "tenant" } else { "system" };
            assert!(
                !rows.iter().any(|row| row.contains(&Value::Str(the_other_corpus.to_string()))),
                "`{sought}` with {id} answered from the other corpus: {rows:?}"
            );
        }
    }
    assert!(of_the_system >= 12, "only {of_the_system} rows were read from the other namespace");
    // The seek is what read the other namespace.
    let (sought, _) = both_ways(questions[0]);
    let (rows, t) = engram_observe::with_trace(|| {
        with_federation(Some(Arc::clone(&fed)), || ask(&tenant, &sought, &with(ids[0])))
    });
    assert!(rows.is_ok_and(|rows| rows.len() == 1));
    assert!(counter(&t, SOUGHT) >= 1, "{:?}", t.counters());
}
