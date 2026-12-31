//! A writing statement that walks its start's label registers its WHERE's
//! list as the start's predicate (ledger L-2304).
//!
//! Under precision locking a writing `MATCH` refuses its commit for a node
//! another transaction makes match meanwhile, where its start was sought: by
//! its pattern's map, by an equality of the WHERE, or by a list on a
//! declared key (ledger L-2303). Where no seek served the list, a key with
//! no index, a null in the list or a list too wide to beat the label, the
//! label was walked and nothing was registered. The walk's record of every
//! member catches a member given a value of the list; one MADE with it was
//! not seen, and the statement committed over it.
//!
//! Held here: on each of those three roads a node made with a value of the
//! list refuses the commit under precision locking, and one made apart does
//! not; without precision locking neither does; the list of fewest values
//! is the one registered, a null left out; a list of more values than the
//! transaction may register registers the label whole (ledger L-2521), so
//! any node of the label made meanwhile refuses the commit and a node of
//! another label does not; a list that names nothing registers nothing; one
//! on a property nothing has written yet is registered by the property's
//! name, and a node made with a value of it refuses the commit (ledger
//! L-2373); a start with a map registers its map and no list; and the
//! answer is the walk's, registered or not.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, GraphTxn, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const REGISTERED: &str = "graph.predicate restrictions recorded per row";
const LIST_REGISTERED: &str = "interp.materialising start walked its label and registered its WHERE's list";
const PAST_THE_CAP: &str = "interp.materialising start walked its label and registered its label whole: its WHERE's \
                            list has more values than the transaction may register";
const WHOLE_RECORDED: &str = "graph.a restriction of a label whole recorded past the cap";
const SOUGHT: &str = "interp.materialising start sought by its WHERE's list on a declared key";

const ARTICLES: i64 = 3_000;

fn counted(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_stmt(g, &stmt, params));
    (r.unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows, c.into_iter().collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

/// Three thousand articles, each with its own `cedarWhorl` (declared), a
/// `kind` of x, y or z by turns (no index), and a body.
fn estate(precise: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    // Past the cap a label is held whole, as it is past the room for the
    // prints of values (ledger L-2770), which this does without filling.
    g.set_restrictions_cap_for_test(10_000);
    counted(&g, "CREATE INDEX article_id FOR (n:Article) ON (n.cedarWhorl)", BTreeMap::new());
    let body = "t".repeat(300);
    for i in 0..ARTICLES {
        let props: BTreeMap<String, Value> = [
            ("cedarWhorl", Value::Str(format!("a-{i:05}"))),
            ("kind", s(["x", "y", "z"][(i % 3) as usize])),
            ("content", s(&body)),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        g.create_node(&["Article".to_string()], &props).expect("an article");
    }
    g.set_precision_locking(precise);
    g
}

fn list(values: Vec<Value>) -> BTreeMap<String, Value> {
    BTreeMap::from([("list".to_string(), Value::List(values.into()))])
}

/// The statement in a transaction held open, what it answered and counted.
fn held(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>, GraphTxn) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let txn = g.open_txn();
    let (txn, (r, c)) = g.with_txn(txn, || engram_observe::with_counters(|| run_stmt(g, &stmt, params)));
    (r.unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows, c.into_iter().collect(), txn)
}

/// Whether `other`, committed by another transaction while `src` is held
/// open, refuses its commit. The held transaction also makes a node of its
/// own: one that wrote nothing has nothing to validate and commits whatever
/// it read, and a statement here may match nothing.
fn aborted(precise: bool, src: &str, params: BTreeMap<String, Value>, other: &str) -> bool {
    let g = estate(precise);
    let (_, _, txn) = held(&g, src, params);
    let mark = parse_any("CREATE (:Marker {i: 1})").expect("parse");
    let (txn, r) = g.with_txn(txn, || run_stmt(&g, &mark, BTreeMap::new()));
    r.expect("the transaction's own write");
    counted(&g, other, BTreeMap::new());
    matches!(g.commit_owned(txn), Err(GraphError::TxnConflict))
}

const BY_KIND: &str = "MATCH (a:Article) WHERE a.kind IN $list SET a.seen = 1 RETURN count(a) AS n";
const BY_ID: &str = "MATCH (a:Article) WHERE a.cedarWhorl IN $list SET a.seen = 1 RETURN count(a) AS n";

/// Four hundred ids of the three thousand: too wide to beat the label, so
/// the label is walked.
fn wide() -> Vec<Value> {
    (0..400).map(|k| Value::Str(format!("a-{:05}", k * 7))).collect()
}

/// THE THREE ROADS NO SEEK SERVES: a key with no index, a null in the list,
/// a list too wide. On each the label is walked, the list is registered,
/// and a node made with a value of it refuses the commit under precision
/// locking and is not seen without it.
#[test]
fn a_node_made_with_a_value_of_the_list_refuses_the_walk() {
    let roads: [(&str, &str, Vec<Value>, &str, &str); 3] = [
        (
            "a key with no index",
            BY_KIND,
            vec![s("x")],
            "CREATE (:Article {cedarWhorl: 'new-1', kind: 'x'})",
            "CREATE (:Article {cedarWhorl: 'new-1', kind: 'q'})",
        ),
        (
            "a null in the list",
            BY_ID,
            vec![s("a-00003"), Value::Null, s("a-00010")],
            "CREATE (:Article {cedarWhorl: 'a-00010', kind: 'x'})",
            "CREATE (:Article {cedarWhorl: 'new-2', kind: 'x'})",
        ),
        (
            "a list too wide to beat the label",
            BY_ID,
            wide(),
            "CREATE (:Article {cedarWhorl: 'a-00007', kind: 'x'})",
            "CREATE (:Article {cedarWhorl: 'new-3', kind: 'x'})",
        ),
    ];
    for (what, src, values, of_the_list, apart) in roads {
        // The road is the walk, and the list is registered on it.
        let g = estate(true);
        let (rows, c, txn) = held(&g, src, list(values.clone()));
        g.rollback_owned(txn);
        let named = values.iter().filter(|v| !matches!(v, Value::Null)).count() as u64;
        assert_eq!(count(&c, SOUGHT), 0, "{what}: the premise, no seek serves it: {c:#?}");
        assert_eq!(count(&c, LIST_REGISTERED), 1, "{what}: {c:#?}");
        assert_eq!(count(&c, REGISTERED), named, "{what}: one restriction a value the list names: {c:#?}");
        // The answer is the walk's, registered or not.
        let without = estate(false);
        let (plain, pc, txn) = held(&without, src, list(values.clone()));
        without.rollback_owned(txn);
        assert_eq!(rows, plain, "{what}: the answer with precision locking and without");
        assert_eq!(count(&pc, REGISTERED) + count(&pc, LIST_REGISTERED), 0, "{what}: {pc:#?}");

        assert!(aborted(true, src, list(values.clone()), of_the_list), "{what}: a node made with a value of the list");
        assert!(!aborted(true, src, list(values.clone()), apart), "{what}: a node made apart");
        assert!(!aborted(false, src, list(values.clone()), of_the_list), "{what}: without precision locking");
    }
}

/// OF SEVERAL LISTS, THE ONE OF FEWEST VALUES, and an equality is a list of
/// one: every one is a conjunct, so a node that comes to match holds a
/// value of each.
#[test]
fn the_list_of_fewest_values_is_the_one_registered() {
    let g = estate(true);
    let src = "MATCH (a:Article) WHERE a.kind IN ['x', 'y'] AND a.content IN $list SET a.seen = 1 RETURN count(a) AS n";
    let (_, c, txn) = held(&g, src, list(vec![s("one"), s("two"), s("three")]));
    g.rollback_owned(txn);
    assert_eq!((count(&c, LIST_REGISTERED), count(&c, REGISTERED)), (1, 2), "the two kinds, not the three bodies: {c:#?}");

    // With one body in its list, the body's is the list of fewest values.
    // A node made with that body and a kind apart cannot match, and still
    // refuses: the predicate registered is the body's alone. One made with
    // a kind of the list and another body does not.
    let (_, c, txn) = held(&g, src, list(vec![s("one")]));
    g.rollback_owned(txn);
    assert_eq!((count(&c, LIST_REGISTERED), count(&c, REGISTERED)), (1, 1), "the one body: {c:#?}");
    assert!(aborted(true, src, list(vec![s("one")]), "CREATE (:Article {cedarWhorl: 'n', kind: 'q', content: 'one'})"));
    assert!(!aborted(true, src, list(vec![s("one")]), "CREATE (:Article {cedarWhorl: 'n', kind: 'x', content: 'two'})"));
}

/// MORE VALUES THAN THE TRANSACTION MAY REGISTER: the list is not
/// registered in part; the label is registered whole instead (ledger
/// L-2521), and says so in its counters. An article made meanwhile refuses
/// the commit, with a value of the list or without one; a node of another
/// label does not. And an empty list names nothing.
#[test]
fn a_list_past_the_cap_registers_the_label_whole() {
    let many: Vec<Value> = (0..10_001).map(|k| Value::Str(format!("none-{k}"))).chain([s("a-00003")]).collect();
    let g = estate(true);
    let (rows, c, txn) = held(&g, BY_ID, list(many.clone()));
    g.rollback_owned(txn);
    assert_eq!(rows, [vec![Value::Int(1)]]);
    assert_eq!((count(&c, PAST_THE_CAP), count(&c, LIST_REGISTERED), count(&c, REGISTERED)), (1, 0, 0), "{c:#?}");
    assert_eq!(count(&c, WHOLE_RECORDED), 1, "{c:#?}");
    assert!(aborted(true, BY_ID, list(many.clone()), "CREATE (:Article {cedarWhorl: 'none-5', kind: 'x'})"));
    assert!(aborted(true, BY_ID, list(many.clone()), "CREATE (:Article {cedarWhorl: 'apart', kind: 'x'})"));
    assert!(!aborted(true, BY_ID, list(many), "CREATE (:Aside {cedarWhorl: 'none-5'})"));

    let (rows, c, txn) = held(&g, BY_KIND, list(Vec::new()));
    g.rollback_owned(txn);
    assert_eq!(rows, [vec![Value::Int(0)]]);
    assert_eq!(count(&c, REGISTERED), 0, "{c:#?}");
}

/// A START WITH A MAP registers its map, as it always did, and no list; and
/// a list that holds a list is registered whole: the commit asks `=` of a list
/// as of any value, and a node made with either refuses it.
#[test]
fn a_start_with_a_map_registers_no_list_and_a_list_of_lists_is_registered() {
    let g = estate(true);
    let src = "MATCH (a:Article {kind: 'x'}) WHERE a.cedarWhorl IN $list SET a.seen = 1 RETURN count(a) AS n";
    let (_, c, txn) = held(&g, src, list(vec![s("a-00003"), Value::Null]));
    g.rollback_owned(txn);
    assert_eq!(count(&c, LIST_REGISTERED), 0, "{c:#?}");

    let nested = Value::List(vec![s("x")].into());
    let (_, c, txn) = held(&g, BY_KIND, list(vec![nested.clone(), s("y")]));
    g.rollback_owned(txn);
    assert_eq!((count(&c, LIST_REGISTERED), count(&c, REGISTERED)), (1, 2), "{c:#?}");
    assert!(aborted(true, BY_KIND, list(vec![nested.clone(), s("q")]), "CREATE (:Article {cedarWhorl: 'n', kind: ['x']})"));
    assert!(!aborted(true, BY_KIND, list(vec![nested, s("q")]), "CREATE (:Article {cedarWhorl: 'n', kind: ['y']})"));
}

/// THE LISTS THAT NAME NOTHING: an empty list and a list of nulls are true
/// of no node. Nothing is registered, the statement matches nothing, and a
/// node another transaction makes commits beside it on both settings.
#[test]
fn a_list_that_names_nothing_registers_nothing() {
    for (what, values) in [("an empty list", Vec::new()), ("a list of nulls", vec![Value::Null, Value::Null])] {
        let g = estate(true);
        let (rows, c, txn) = held(&g, BY_ID, list(values.clone()));
        g.rollback_owned(txn);
        assert_eq!(rows, [vec![Value::Int(0)]], "{what}");
        assert_eq!(count(&c, REGISTERED) + count(&c, LIST_REGISTERED), 0, "{what}: {c:#?}");
        for precise in [true, false] {
            assert!(
                !aborted(precise, BY_ID, list(values.clone()), "CREATE (:Article {cedarWhorl: 'new-9', kind: 'x'})"),
                "{what}, precision locking {precise}"
            );
        }
    }
}

/// A PROPERTY NOTHING HAS WRITTEN YET is registered by its name, as a
/// pattern that names one is (ledger L-2373): a node made meanwhile with a
/// value of the list, the property's first, refuses the commit, and one made
/// with another value does not. Beside a list on a written property, it is
/// still the list of fewest values that is registered.
#[test]
fn a_list_on_a_property_not_written_yet_is_registered_by_its_name() {
    let src = "MATCH (a:Article) WHERE a.neverWritten IN $list SET a.seen = 1 RETURN count(a) AS n";
    let g = estate(true);
    let (rows, c, txn) = held(&g, src, list(vec![s("v")]));
    g.rollback_owned(txn);
    assert_eq!(rows, [vec![Value::Int(0)]]);
    assert_eq!((count(&c, REGISTERED), count(&c, LIST_REGISTERED)), (1, 1), "{c:#?}");
    assert!(aborted(true, src, list(vec![s("v")]), "CREATE (:Article {cedarWhorl: 'new-8', neverWritten: 'v'})"));
    assert!(!aborted(true, src, list(vec![s("v")]), "CREATE (:Article {cedarWhorl: 'new-8', neverWritten: 'w'})"));
    assert!(!aborted(false, src, list(vec![s("v")]), "CREATE (:Article {cedarWhorl: 'new-8', neverWritten: 'v'})"));

    // One value against two kinds: the unwritten property's list is the one
    // registered, so a node with its value and a kind apart refuses, and one
    // with a kind of the list and another value does not.
    let both = "MATCH (a:Article) WHERE a.neverWritten IN $list AND a.kind IN ['x', 'y'] SET a.seen = 1 RETURN \
                count(a) AS n";
    let (_, c, txn) = held(&g, both, list(vec![s("v")]));
    g.rollback_owned(txn);
    assert_eq!((count(&c, LIST_REGISTERED), count(&c, REGISTERED)), (1, 1), "{c:#?}");
    assert!(aborted(
        true,
        both,
        list(vec![s("v")]),
        "CREATE (:Article {cedarWhorl: 'new-8', neverWritten: 'v', kind: 'q'})"
    ));
    assert!(!aborted(
        true,
        both,
        list(vec![s("v")]),
        "CREATE (:Article {cedarWhorl: 'new-8', neverWritten: 'w', kind: 'x'})"
    ));
}

