//! `db.schema.nodeTypeProperties()` and `db.schema.relTypeProperties()`: what
//! they answer, what a session that sees part of a graph is told, and what a
//! commit that rests on them is held to.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_statement};
use engram_graph::{
    AccessScope, ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, GraphTxn, RunError, Visibility, run_query,
    with_access,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const NODES: &str = "CALL db.schema.nodeTypeProperties()";
const RELS: &str = "CALL db.schema.relTypeProperties()";

fn try_run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &stmt, BTreeMap::new()).map(|r| r.rows)
}

#[track_caller]
fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    try_run(g, q).unwrap_or_else(|e| panic!("`{q}`: {e:?}"))
}

/// A row as one line: texts bare, lists in brackets.
fn line(row: &[Value]) -> String {
    fn one(v: &Value) -> String {
        match v {
            Value::Str(s) => s.clone(),
            Value::Bool(b) => b.to_string(),
            Value::Null => "-".to_string(),
            Value::List(items) => format!("[{}]", items.iter().map(one).collect::<Vec<_>>().join(" ")),
            other => format!("{other:?}"),
        }
    }
    row.iter().map(one).collect::<Vec<_>>().join(" ")
}

fn lines(rows: &[Vec<Value>]) -> Vec<String> {
    rows.iter().map(|r| line(r)).collect()
}

fn harbour() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(
        &g,
        "CREATE (a:Boat {name: 'Ada', tons: 12, tags: ['red', 'old']}), (b:Boat {name: 'Bea', tons: 9.5}), \
         (c:Boat:Tug {name: 'Cal', built: date('1990-02-03'), at: [1, 2]}), (q:Quay), ({loose: true}), \
         (a)-[:MOORED {since: 3}]->(q), (b)-[:MOORED]->(q), (c)-[:TOWS]->(a)",
    );
    g
}

#[test]
fn they_tell_the_properties_of_each_set_of_labels_and_of_each_type() {
    let g = harbour();
    assert_eq!(
        lines(&run(&g, NODES)),
        [
            " [] loose [Boolean] true",
            ":`Boat` [Boat] name [String] true",
            ":`Boat` [Boat] tags [StringArray] false",
            ":`Boat` [Boat] tons [Double Long] true",
            ":`Boat`:`Tug` [Boat Tug] at [LongArray] true",
            ":`Boat`:`Tug` [Boat Tug] built [Date] true",
            ":`Boat`:`Tug` [Boat Tug] name [String] true",
            ":`Quay` [Quay] - - false",
        ],
        "the properties of the nodes"
    );
    assert_eq!(
        lines(&run(&g, RELS)),
        [":`MOORED` since [Long] false", ":`TOWS` - - false"],
        "the properties of the relationships"
    );
}

#[test]
fn a_yield_and_a_where_read_them_as_of_any_procedure() {
    let g = harbour();
    let q = format!("{NODES} YIELD nodeLabels, propertyName AS p WHERE p = 'name' RETURN nodeLabels ORDER BY size(nodeLabels)");
    assert_eq!(lines(&run(&g, &q)), ["[Boat]", "[Boat Tug]"]);
    let none = format!("UNWIND [] AS x {NODES} YIELD nodeType RETURN nodeType");
    assert!(run(&g, &none).is_empty());
    let empty = Graph::new(Store::new(), Realm(1), Namespace(1));
    assert!(run(&empty, NODES).is_empty() && run(&empty, RELS).is_empty());
}

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|x| x.to_string()).collect()
}

fn hidden(names: &[&str]) -> Visibility {
    Visibility { only: None, hidden: set(names) }
}

/// Under every scope the two answer what they would of a graph that held only
/// what the scope shows.
#[test]
fn a_session_is_told_of_nothing_it_cannot_see() {
    let g = harbour();
    let all = Visibility::all;
    let under = |labels: Visibility, types: Visibility, denied: &[&str], q: &str| {
        let scope = AccessScope { labels, types, denied_props: set(denied) };
        lines(&with_access(Some(Arc::new(scope)), || run(&g, q)))
    };
    let told = under(hidden(&["Tug"]), all(), &[], NODES);
    assert!(!told.iter().any(|l| l.contains("Tug") || l.contains("built")), "a hidden label's nodes are told of: {told:?}");
    assert_eq!(told.len(), 5, "{told:?}");
    // An end that is hidden hides the relationship, and its type with it.
    let told = under(hidden(&["Tug"]), all(), &[], RELS);
    assert_eq!(told, [":`MOORED` since [Long] false"], "a relationship with a hidden end is told of");
    let told = under(all(), hidden(&["MOORED"]), &[], RELS);
    assert_eq!(told, [":`TOWS` - - false"], "a relationship of a hidden type is told of");
    // What is mandatory is so among the nodes that are seen: every boat that is
    // no tug has its tonnage.
    let only = Visibility { only: Some(set(&["Quay"])), hidden: BTreeSet::new() };
    let told = under(only, all(), &[], NODES);
    assert_eq!(told, [":`Quay` [Quay] - - false"], "nodes of a label that is not granted are told of");
    // A denied property is as one that is not there, a shape of nothing else too.
    let told = under(all(), all(), &["loose", "since", "tons"], NODES);
    assert!(!told.iter().any(|l| l.contains("tons") || l.contains("loose")), "a denied property is told of: {told:?}");
    assert_eq!(told[0], " [] - - false", "a denied property is told of");
    let told = under(all(), all(), &["since"], RELS);
    assert_eq!(told[0], ":`MOORED` - - false", "a denied property is told of");
}

/// A property whose values are encrypted is there for a session that may open
/// it, and is not for another.
#[test]
fn an_encrypted_property_is_told_of_to_who_may_read_it() {
    let rng = Arc::new(SystemKeyRng::new());
    let store = Store::with_at_rest(AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1),
    ));
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    let ring = Arc::clone(store.at_rest().expect("at rest").ring());
    ring.provision(Realm(7), 1).expect("tenant key");
    let key = ring.create_column_key(Realm(7), 1).expect("column key");
    let mut catalogue = ColumnCatalog::default();
    catalogue.columns.insert(
        "pay".to_string(),
        ColumnDef { mode: Mode::Randomized, keys: vec![key], audit_reads: false, state: ColumnPhase::Active },
    );
    g.set_columns(catalogue).expect("columns");
    let as_one_who_opens = |names: &[&str], q: &str| {
        let grants = ColumnGrants { decrypt: names.iter().map(|s| s.to_string()).collect(), search: Default::default() };
        let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        let r = g.with_columns(&grants, || run_query(&g, &stmt, BTreeMap::new())).expect("keys").0;
        lines(&r.unwrap_or_else(|e| panic!("`{q}`: {e:?}")).rows)
    };
    as_one_who_opens(&["pay"], "CREATE (:Hand {name: 'h', pay: 7})-[:HIRED {pay: 9}]->(:Hand {name: 'i', pay: 8})");
    for q in [NODES, RELS] {
        let opens = as_one_who_opens(&["pay"], q);
        assert!(opens.iter().any(|l| l.contains("pay [Long] true")), "{q}: {opens:?}");
        let does_not = as_one_who_opens(&[], q);
        assert!(!does_not.iter().any(|l| l.contains("pay")), "{q} tells of a property that cannot be read: {does_not:?}");
    }
}

fn in_txn(g: &Graph, txn: GraphTxn, src: &str) -> GraphTxn {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, BTreeMap::new()));
    r.unwrap_or_else(|e| panic!("run `{src}`: {e:?}"));
    txn
}

/// A transaction that wrote on what they told it is refused where another made
/// a node, or a relationship, they would have told of.
#[test]
fn what_they_did_not_find_is_not_made_behind_a_transactions_back() {
    let commits = |looks: &str, meanwhile: &str| {
        let store = Store::new();
        let on = |s: &Store| {
            let g = Graph::new(s.clone(), Realm(1), Namespace(1));
            g.set_precision_locking(true);
            g
        };
        let (one, other) = (on(&store), on(&store));
        let seed = in_txn(&one, one.open_txn(), "CREATE (:Boat {k: 1}), (:Quay {k: 2}), (:Total {v: 0})");
        one.commit_owned(seed).expect("seed");
        let txn = in_txn(&one, one.open_txn(), looks);
        let txn = in_txn(&one, txn, "MATCH (t:Total) SET t.v = 1");
        let theirs = in_txn(&other, other.open_txn(), meanwhile);
        other.commit_owned(theirs).expect("the other commits first");
        one.commit_owned(txn).is_ok()
    };
    let boat = "CREATE (:Boat {k: 3})";
    let moors = "MATCH (b:Boat), (q:Quay) CREATE (b)-[:MOORED]->(q)";
    // The control: a transaction that looked at neither.
    assert!(commits("RETURN 1 AS one", boat) && commits("RETURN 1 AS one", moors), "the rig refuses whatever is asked");
    assert!(!commits(NODES, boat), "a node was made behind the back of what read every node");
    assert!(!commits(RELS, moors), "a relationship was made behind the back of what read every one");
}
