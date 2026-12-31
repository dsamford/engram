//! A uniqueness constraint holds beside another transaction whatever values its property
//! holds: a node with a NaN or a vector there as it is declared, one written later, or
//! neither. Two overlapping transactions make no two nodes of one value.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, GraphTxn, MarkersState, RunError, run_stmt};
use engram_key::{COMMIT_TS_LEN, KeyPrefix, Kind, Namespace, Partition, Realm, encode_key};
use engram_store::{Store, StoredValue};

type Rows = Vec<Vec<Value>>;
/// A transaction that wrote and has not ended, or how it ended as it wrote.
type Wrote = (GraphTxn, Option<End>);

fn asked(g: &Graph, src: &str) -> Result<Rows, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows)
}

fn run(g: &Graph, src: &str) -> Rows {
    asked(g, src).unwrap_or_else(|e| panic!("run {src}: {e:?}"))
}

/// What a session's writes came to.
#[derive(Debug, Clone, Copy, PartialEq)]
enum End {
    Stood,
    /// By the constraint, as it wrote.
    ByTheConstraint,
    /// By its commit, as a conflict.
    ByItsCommit,
}

fn wrote(g: &Graph, txn: GraphTxn, src: &str) -> (GraphTxn, Option<End>) {
    let (txn, r) = g.with_txn(txn, || asked(g, src));
    match r {
        Ok(_) => (txn, None),
        Err(RunError::Graph(GraphError::ConstraintViolation(_))) => (txn, Some(End::ByTheConstraint)),
        Err(e) => panic!("{src}: {e:?}"),
    }
}

fn ends(g: &Graph, txn: GraphTxn, already: Option<End>) -> End {
    if let Some(end) = already {
        g.rollback_owned(txn);
        return end;
    }
    match g.commit_owned(txn) {
        Ok(()) => End::Stood,
        Err(GraphError::TxnConflict) => End::ByItsCommit,
        Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
    }
}

const NAN: &str = "CREATE (:Badge {k: -1, tag: 0.0 / 0.0})";
const VECTOR: &str = "CREATE (:Badge {k: -1, tag: vector([1.0, 2.0], 2, FLOAT32)})";
const DECLARE: &str = "CREATE CONSTRAINT badge_tag FOR (n:Badge) REQUIRE n.tag IS UNIQUE";

/// Twenty badges, `before` made before the constraint is declared and `after` after it.
fn graph(before: Option<&str>, after: Option<&str>) -> Graph {
    graph_in(&Store::new(), before, after)
}

fn graph_in(store: &Store, before: Option<&str>, after: Option<&str>) -> Graph {
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(100, 119) AS k CREATE (:Badge {k: k, tag: k})");
    before.iter().for_each(|src| drop(run(&g, src)));
    run(&g, DECLARE);
    after.iter().for_each(|src| drop(run(&g, src)));
    for _ in 0..2 {
        run(&g, "MATCH (n:Badge {tag: 5}) RETURN n.k AS k");
    }
    g.set_precision_locking(true);
    g
}

/// The rows of `kind` this graph keeps in `store`.
fn rows_of(kind: Kind) -> KeyPrefix {
    KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind, partition: Partition(0) }
}

/// The markers the store holds, those of a value no node has any more included.
fn markers(store: &Store) -> usize {
    store.scan_body_prefix(&rows_of(Kind::INDEX_ENTRY), b"U").len()
}

fn plan(g: &Graph, src: &str) -> String {
    let stmt = parse_any(src).expect("parse");
    format!("{:?}", engram_graph::explain::describe(g, &stmt, &BTreeMap::new()).expect("described"))
}

fn state(g: &Graph) -> MarkersState {
    let told = g.check_constraint_markers().expect("the check");
    assert_eq!(told.len(), 1, "the premise: one constraint: {told:?}");
    told[0].state
}

/// How the value is made, by one transaction and by the other.
fn makes(how: &str, k: i64, value: &str) -> String {
    match how {
        "CREATE" => format!("CREATE (:Badge {{k: {k}, tag: {value}}})"),
        _ => format!("MERGE (n:Badge {{tag: {value}}}) ON CREATE SET n.k = {k}"),
    }
}

/// TWO THAT OVERLAP, each making the value before either has committed; and one that begins
/// and makes it while the other's commit is visible and not yet recorded. One node of the
/// value is left, whatever stood in the property as the constraint was declared or came
/// after it, and whichever way each makes it.
#[test]
fn two_transactions_make_no_two_nodes_of_one_value() {
    let mut twice = Vec::new();
    for (what, before, after, value) in [
        ("the control", None, None, "7"),
        ("a NaN stood", Some(NAN), None, "7"),
        ("a vector stood", Some(VECTOR), None, "7"),
        ("a NaN came later", None, Some(NAN), "7"),
        ("a vector came later", None, Some(VECTOR), "7"),
        ("the value is a vector", None, None, "vector([3.0, 4.0], 2, FLOAT32)"),
    ] {
        for (first, second) in [("CREATE", "CREATE"), ("CREATE", "MERGE"), ("MERGE", "CREATE"), ("MERGE", "MERGE")] {
            for unrecorded in [false, true] {
                let what = format!("{what}: {first}, then {second}, the first's commit unrecorded: {unrecorded}");
                let g = graph(before, after);
                let markers = state(&g);
                let (one, two) = (makes(first, 1, value), makes(second, 2, value));
                let end = if unrecorded {
                    let held: Arc<Mutex<Option<Wrote>>> = Arc::default();
                    let keep = Arc::clone(&held);
                    g.set_commit_window_hook_for_test(Some(Arc::new(move |g: &Graph, _: u64| {
                        *keep.lock().unwrap_or_else(|e| e.into_inner()) = Some(wrote(g, g.open_txn(), &two));
                    })));
                    let (txn, already) = wrote(&g, g.open_txn(), &one);
                    assert_eq!(ends(&g, txn, already), End::Stood, "the first: {what}");
                    let second = held.lock().unwrap_or_else(|e| e.into_inner()).take();
                    let (txn, already) = second.expect("the second wrote in the window");
                    ends(&g, txn, already)
                } else {
                    let (a, a_already) = wrote(&g, g.open_txn(), &one);
                    let (b, b_already) = wrote(&g, g.open_txn(), &two);
                    assert_eq!(ends(&g, a, a_already), End::Stood, "the first: {what}");
                    ends(&g, b, b_already)
                };
                let left = run(&g, "MATCH (n:Badge) WHERE n.k IN [1, 2] RETURN n.k AS k").len();
                println!("VERDICT {what}: markers {markers:?}, the second: {end:?}, left {left}");
                if left != 1 {
                    twice.push(format!("{what}: {left} nodes"));
                }
            }
        }
    }
    assert!(twice.is_empty(), "a uniqueness constraint let two nodes of one value in: {twice:#?}");
}

/// Beside no other, each such constraint refuses a second node of a value.
#[test]
fn one_after_the_other_is_refused_whatever_the_property_holds() {
    for (before, after) in [(None, None), (Some(NAN), None), (Some(VECTOR), None), (None, Some(NAN)), (None, Some(VECTOR))] {
        let g = graph(before, after);
        run(&g, "CREATE (:Badge {k: 1, tag: 7})");
        let again = asked(&g, "CREATE (:Badge {k: 2, tag: 7})");
        assert!(
            matches!(again, Err(RunError::Graph(GraphError::ConstraintViolation(_)))),
            "{before:?} before, {after:?} after: {again:?}"
        );
    }
}

/// The key a commit was refused for: whose node it is, by its `k`, and whether the
/// transaction had read it.
#[derive(Debug, PartialEq)]
struct Moved {
    badge: Option<i64>,
    read: bool,
}

/// The `k` of the badge whose node one of `keys` names.
fn badge_of(g: &Graph, keys: &[Vec<u8>]) -> Option<i64> {
    let node_key = |id: i64| {
        let mut key = encode_key(&rows_of(Kind::NODE), &(id as u64).to_be_bytes(), 0);
        key.truncate(key.len() - COMMIT_TS_LEN);
        key
    };
    run(g, "MATCH (n:Badge) RETURN n.k AS k, id(n) AS i").iter().find_map(|row| match row.as_slice() {
        [Value::Int(k), Value::Int(id)] if keys.contains(&node_key(*id)) => Some(*k),
        _ => None,
    })
}

/// TWO THAT SET ONE VALUE on two nodes that stood, neither committed as the other writes:
/// one node of the value is left, a value with a marker and one without.
///
/// By the marker, where the value has one. Where it has none, by the WALK: each looks for the
/// value in every node of the label, and so has read the other's node, which has moved. What
/// the walk did not find is held as well, and not needed here; a node that was not yet of the
/// label is the case it is for ([`two_nodes_given_the_label_are_no_two_of_one_value`]).
#[test]
fn two_transactions_set_no_two_nodes_to_one_value() {
    for value in ["7000", "vector([3.0, 4.0], 2, FLOAT32)"] {
        for before in [None, Some(NAN)] {
            let g = graph(before, None);
            let sets = |k: i64| format!("MATCH (n:Badge {{k: {k}}}) SET n.tag = {value}");
            let (a, a_already) = wrote(&g, g.open_txn(), &sets(100));
            let (b, b_already) = wrote(&g, g.open_txn(), &sets(101));
            assert_eq!(ends(&g, a, a_already), End::Stood, "the first: {value}, {before:?} before");
            assert_eq!(b_already, None, "the premise: the second wrote before the first's commit");
            let moved = match g.commit_owned_reporting(b) {
                Ok(()) => None,
                Err((GraphError::TxnConflict, info)) => Some(Moved {
                    badge: info.as_ref().and_then(|i| badge_of(&g, &i.conflicting)),
                    read: info.is_some_and(|i| i.read_at.is_some()),
                }),
                Err((e, _)) => panic!("{value}, {before:?} before: {e:?}"),
            };
            println!("VERDICT set to {value}, {before:?} before: the second refused for {moved:?}");
            assert!(
                moved.is_some(),
                "a uniqueness constraint let two nodes be set to one value: {value}, {before:?} before"
            );
            if value.starts_with("vector") {
                let read_the_other = Moved { badge: Some(100), read: true };
                assert_eq!(moved, Some(read_the_other), "held by something else than its walk: {before:?} before");
            }
        }
    }
}

/// Two nodes that stand under other labels, of `first`'s and `second`'s properties, beside a
/// constraint on what a `Badge` holds.
struct Labelled {
    what: &'static str,
    declare: &'static str,
    /// Made before the constraint is declared.
    before: Option<&'static str>,
    /// What both nodes hold.
    held: &'static str,
    /// What each is given, in one SET.
    given: &'static str,
}

const PAIR: &str = "CREATE CONSTRAINT badge_pair FOR (n:Badge) REQUIRE (n.tag, n.part) IS UNIQUE";

const LABELLED: [Labelled; 8] = [
    Labelled { what: "the value is a vector", declare: DECLARE, before: None, held: "tag: vector([3.0, 4.0], 2, FLOAT32)", given: "n:Badge" },
    Labelled {
        what: "the value is a vector, a NaN stood",
        declare: DECLARE,
        before: Some(NAN),
        held: "tag: vector([3.0, 4.0], 2, FLOAT32)",
        given: "n:Badge",
    },
    Labelled { what: "an ordinary value", declare: DECLARE, before: None, held: "tag: 7000", given: "n:Badge" },
    Labelled { what: "an ordinary value, a NaN stood", declare: DECLARE, before: Some(NAN), held: "tag: 7000", given: "n:Badge" },
    Labelled { what: "a pair, the label first", declare: PAIR, before: None, held: "tag: 7000", given: "n:Badge, n.part = 'p'" },
    Labelled { what: "a pair, the label last", declare: PAIR, before: None, held: "tag: 7000", given: "n.part = 'p', n:Badge" },
    Labelled {
        what: "a pair with another part before, the label first",
        declare: PAIR,
        before: None,
        held: "tag: 7000, part: k",
        given: "n:Badge, n.part = 'p'",
    },
    Labelled {
        what: "a pair of a vector and a part, the label first",
        declare: PAIR,
        before: None,
        held: "tag: vector([3.0, 4.0], 2, FLOAT32)",
        given: "n:Badge, n.part = 'p'",
    },
];

/// TWO NODES OF ONE VALUE THAT ARE GIVEN THE LABEL, and hold what the constraint is on before
/// it or by the same SET: one after the other, overlapping, and the first visible and not yet
/// recorded as the second begins. One is given it. The two stand under labels of their own,
/// so neither statement reads the other's node to find its own, and the walk for a value
/// without a marker does not meet it: it is no `Badge` yet. By the marker, or by the hold.
#[test]
fn two_nodes_given_the_label_are_no_two_of_one_value() {
    let mut twice = Vec::new();
    for case in &LABELLED {
        for when in ["one after the other", "overlapping", "the first not yet recorded"] {
            let what = format!("{}, {when}", case.what);
            let g = Graph::new(Store::new(), Realm(1), Namespace(1));
            run(&g, "UNWIND range(100, 119) AS k CREATE (:Badge {k: k, tag: k, part: 'q'})");
            case.before.iter().for_each(|src| drop(run(&g, src)));
            run(&g, case.declare);
            for (label, k) in [("First", 1), ("Second", 2)] {
                run(&g, &format!("UNWIND [{k}] AS k CREATE (:{label} {{k: k, {}}})", case.held));
            }
            g.set_precision_locking(true);
            let gives = |label: &str| format!("MATCH (n:{label}) SET {}", case.given);
            let (one, two) = (gives("First"), gives("Second"));
            let end = match when {
                "overlapping" => {
                    let (a, a_already) = wrote(&g, g.open_txn(), &one);
                    let (b, b_already) = wrote(&g, g.open_txn(), &two);
                    assert_eq!(ends(&g, a, a_already), End::Stood, "the first: {what}");
                    ends(&g, b, b_already)
                }
                "one after the other" => {
                    let (a, a_already) = wrote(&g, g.open_txn(), &one);
                    assert_eq!(ends(&g, a, a_already), End::Stood, "the first: {what}");
                    let (b, b_already) = wrote(&g, g.open_txn(), &two);
                    ends(&g, b, b_already)
                }
                _ => {
                    let held: Arc<Mutex<Option<Wrote>>> = Arc::default();
                    let keep = Arc::clone(&held);
                    g.set_commit_window_hook_for_test(Some(Arc::new(move |g: &Graph, _: u64| {
                        *keep.lock().unwrap_or_else(|e| e.into_inner()) = Some(wrote(g, g.open_txn(), &two));
                    })));
                    let (a, a_already) = wrote(&g, g.open_txn(), &one);
                    assert_eq!(ends(&g, a, a_already), End::Stood, "the first: {what}");
                    let second = held.lock().unwrap_or_else(|e| e.into_inner()).take();
                    let (b, b_already) = second.expect("the second wrote in the window");
                    ends(&g, b, b_already)
                }
            };
            let left = run(&g, "MATCH (n:Badge) WHERE n.k IN [1, 2] RETURN n.k AS k").len();
            println!("VERDICT given the label, {what}: the second: {end:?}, left {left}");
            if left != 1 {
                twice.push(format!("{what}: {left} nodes"));
            }
            assert_eq!(g.verify_constraint_markers().expect("the check"), Vec::<String>::new(), "{what}");
        }
    }
    assert!(twice.is_empty(), "two nodes of one value were given a constraint's label: {twice:#?}");
}

/// A VALUE THAT TURNS from one with a marker to one without, and back, and its node's
/// delete: the marker goes, comes and goes with it, and the value is free or taken as they
/// say. The other nodes' markers stand throughout, in a constraint declared beside a NaN
/// as in one that was not.
#[test]
fn a_marker_goes_and_comes_with_its_value() {
    for before in [None, Some(NAN), Some(VECTOR)] {
        for odd in ["0.0 / 0.0", "vector([3.0, 4.0], 2, FLOAT32)"] {
            let store = Store::new();
            let g = graph_in(&store, before, None);
            let what = format!("{before:?} before, then {odd}");
            let held = |step: &str, n: usize| {
                assert_eq!(markers(&store), n, "the markers held after {step}: {what}");
                assert_eq!(state(&g), MarkersState::Checked, "after {step}: {what}");
                assert_eq!(g.verify_constraint_markers().expect("the check"), Vec::<String>::new(), "after {step}: {what}");
            };
            let taken = |k: i64, tag: &str| {
                let made = asked(&g, &format!("CREATE (:Badge {{k: {k}, tag: {tag}}})"));
                match made {
                    Ok(_) => false,
                    Err(RunError::Graph(GraphError::ConstraintViolation(_))) => true,
                    Err(e) => panic!("{what}: {e:?}"),
                }
            };
            held("the declaration", 20);
            run(&g, &format!("MATCH (n:Badge {{k: 100}}) SET n.tag = {odd}"));
            held("a value with a marker turned to one without", 19);
            run(&g, "MATCH (n:Badge {k: 100}) SET n.tag = 7000");
            held("one without turned to a value with a marker", 20);
            assert!(taken(1, "7000"), "a value a SET gave was made a second time: {what}");
            assert!(!taken(1, "100"), "a value a SET took away was still held: {what}");
            held("the value left was made again", 21);
            run(&g, "MATCH (n:Badge {k: 100}) DELETE n");
            held("its node was deleted", 20);
            assert!(!taken(2, "7000"), "a deleted node's value was still held: {what}");
            held("the deleted node's value was made again", 21);
        }
    }
}

const SOUGHT: &str = "MATCH (n:Badge {tag: 5}) RETURN n.k AS k";
const BY_THE_MARKERS: &str = "by the markers of the constraint badge_tag";

/// WHAT STANDS IN THE PROPERTY AS A CONSTRAINT IS DECLARED takes no other value's markers
/// from it: EXPLAIN names them for a value sought, and the check reads its members.
#[test]
fn a_constraint_declared_beside_an_odd_value_has_its_markers() {
    for before in [None, Some(NAN), Some(VECTOR)] {
        let g = graph(before, None);
        let plan = plan(&g, SOUGHT);
        assert!(
            plan.contains(BY_THE_MARKERS),
            "a constraint declared with {before:?} there is not sought by its markers: {plan}"
        );
        assert_eq!(state(&g), MarkersState::Checked, "{before:?} before");
    }
}

/// ONE THAT KEPT NO MARKERS IS GIVEN THEM as a graph is upgraded, a NaN or a vector among
/// its members or not, and is upgraded once. The markers an earlier declaration left, not
/// kept since, hold no value: one of a value its node no longer has is free.
#[test]
fn an_upgrade_gives_a_constraint_its_markers_beside_an_odd_value() {
    for before in [None, Some(NAN), Some(VECTOR)] {
        let store = Store::new();
        drop(graph_in(&store, before, None));
        let row = br#"{"kind":"unique","label":"Badge","props":["tag"]}"#;
        store
            .put(&rows_of(Kind::KV), b"con:badge_tag", StoredValue::Plain(row.to_vec()))
            .expect("the row of a constraint without markers");
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        g.set_precision_locking(true);
        assert_eq!(state(&g), MarkersState::EnforcedByAWalk, "the premise, {before:?} before");
        let plan_of_it = plan(&g, SOUGHT);
        assert!(!plan_of_it.contains(BY_THE_MARKERS), "the premise: EXPLAIN tells one without markers: {plan_of_it}");
        run(&g, "MATCH (n:Badge {k: 100}) SET n.tag = 7000");
        assert_eq!(g.upgrade_constraint_markers().expect("the upgrade"), (1, Vec::new()), "{before:?} before");
        assert_eq!(
            state(&g),
            MarkersState::Checked,
            "a constraint with {before:?} among its members was upgraded and given no markers"
        );
        assert_eq!(g.verify_constraint_markers().expect("the check"), Vec::<String>::new(), "{before:?} before");
        let plan = plan(&g, SOUGHT);
        assert!(plan.contains(BY_THE_MARKERS), "upgraded, {before:?} before: {plan}");
        assert_eq!(g.upgrade_constraint_markers().expect("again"), (0, Vec::new()), "{before:?} before");
        run(&g, "CREATE (:Badge {k: 1, tag: 100})");
        let again = asked(&g, "CREATE (:Badge {k: 2, tag: 7000})");
        assert!(
            matches!(again, Err(RunError::Graph(GraphError::ConstraintViolation(_)))),
            "{before:?} before: {again:?}"
        );
    }
}
