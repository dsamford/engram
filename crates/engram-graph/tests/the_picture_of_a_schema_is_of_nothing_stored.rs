//! `db.schema.visualization()`: the nodes and relationships it answers, how each
//! is kept from being taken for one the graph stores, what a session that sees
//! part of a graph is told, and what a commit that rests on it is held to.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{AccessScope, Graph, GraphTxn, RunError, Visibility, run_query, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const PICTURE: &str = "CALL db.schema.visualization() YIELD nodes, relationships";

fn try_run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &stmt, BTreeMap::new()).map(|r| r.rows)
}

#[track_caller]
fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    try_run(g, q).unwrap_or_else(|e| panic!("`{q}`: {e:?}"))
}

/// The rows, each as one line: texts bare, lists in brackets.
fn lines(rows: &[Vec<Value>]) -> Vec<String> {
    fn one(v: &Value) -> String {
        match v {
            Value::Str(s) => s.clone(),
            Value::Null => "-".to_string(),
            Value::List(items) => format!("[{}]", items.iter().map(one).collect::<Vec<_>>().join(" ")),
            other => format!("{other:?}"),
        }
    }
    rows.iter().map(|r| r.iter().map(one).collect::<Vec<_>>().join(" ")).collect()
}

fn declare(g: &Graph, ddl: &str) {
    let stmt = parse_any(ddl).unwrap_or_else(|e| panic!("parse `{ddl}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("`{ddl}`: {e:?}"));
}

fn harbour() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(
        &g,
        "CREATE (a:Boat {name: 'Ada', tons: 12}), (b:Boat {name: 'Bea', tons: 9}), (c:Boat:Tug {name: 'Cal', tons: 3}), \
         (q:Quay {k: 1}), ({loose: true}), (a)-[:MOORED {since: 3}]->(q), (b)-[:MOORED]->(q), (c)-[:TOWS]->(a)",
    );
    declare(&g, "CREATE INDEX boat_place FOR (b:Boat) ON (b.name, b.tons)");
    declare(&g, "CREATE CONSTRAINT quay_k FOR (q:Quay) REQUIRE q.k IS UNIQUE");
    g
}

fn nodes_of(g: &Graph) -> Vec<String> {
    lines(&run(g, &format!("{PICTURE} UNWIND nodes AS n RETURN labels(n), n.name, n.indexes, size(n.constraints)")))
}

fn relationships_of(g: &Graph) -> Vec<String> {
    let q = format!("{PICTURE} UNWIND relationships AS r RETURN startNode(r).name, type(r), r.name, endNode(r).name");
    lines(&run(g, &q))
}

#[test]
fn it_answers_a_node_for_each_label_and_a_relationship_for_each_way_a_type_runs() {
    let g = harbour();
    assert_eq!(
        nodes_of(&g),
        ["[Boat] Boat [name,tons] Int(0)", "[Quay] Quay [] Int(1)", "[Tug] Tug [] Int(0)"],
        "the nodes: a label, its name, its indexes, how many constraints"
    );
    assert_eq!(
        relationships_of(&g),
        ["Boat MOORED MOORED Quay", "Boat TOWS TOWS Boat", "Tug TOWS TOWS Boat"],
        "the relationships"
    );
    let rules = lines(&run(&g, &format!("{PICTURE} UNWIND nodes AS n UNWIND n.constraints AS c RETURN c")));
    assert!(rules[0].contains("name='quay_k'") && rules[0].contains("(:Quay {k})"), "the constraint in words: {rules:?}");
    // The ends as `startNode` answers them are the picture's own nodes.
    let same = format!(
        "{PICTURE} UNWIND relationships AS r RETURN all(e IN [startNode(r), endNode(r)] WHERE e IN nodes) AS same"
    );
    assert!(run(&g, &same).iter().all(|r| r[0] == Value::Bool(true)), "an end is none of the nodes");
}

/// However many rows ask for an end, the declared indexes and constraints are
/// read once, for the picture.
#[test]
fn the_ends_of_its_relationships_are_the_nodes_it_was_shown_with() {
    let g = harbour();
    let q = format!(
        "{PICTURE} UNWIND relationships AS r \
         RETURN startNode(r).name, startNode(r).indexes, endNode(r).name, size(endNode(r).constraints)"
    );
    let (rows, trace) = engram_observe::with_trace(|| run(&g, &q));
    assert_eq!(
        lines(&rows),
        ["Boat [name,tons] Quay Int(1)", "Boat [name,tons] Boat Int(0)", "Tug [] Boat Int(0)"],
        "the ends, with what is declared of them"
    );
    let read = trace.counters().get("graph.show indexes").copied().unwrap_or(0);
    assert_eq!(read, 1, "an end was made again from the catalogue");
    // The next statement is shown the schema as it is then.
    declare(&g, "DROP INDEX boat_place");
    assert_eq!(lines(&run(&g, &q))[0], "Boat [] Quay Int(1)", "an end is of an earlier statement's picture");
}

#[test]
fn it_answers_one_row_whatever_the_graph_holds() {
    let empty = Graph::new(Store::new(), Realm(1), Namespace(1));
    let nothing = || Value::List(Vec::new().into());
    assert_eq!(run(&empty, "CALL db.schema.visualization()"), vec![vec![nothing(), nothing()]]);
    let g = harbour();
    let twice = run(&g, &format!("UNWIND [1, 2] AS x {PICTURE} RETURN nodes, relationships"));
    assert_eq!(twice.len(), 2);
    assert_eq!(twice[0], twice[1]);
    assert!(run(&g, &format!("UNWIND [] AS x {PICTURE} RETURN nodes")).is_empty());
}

/// Everything the graph stores.
fn stored(g: &Graph) -> Vec<Vec<Vec<Value>>> {
    vec![
        run(g, "MATCH (n) RETURN id(n), labels(n), properties(n) ORDER BY id(n)"),
        run(g, "MATCH (a)-[r]->(b) RETURN id(r), type(r), properties(r), id(a), id(b) ORDER BY id(r)"),
    ]
}

/// What would walk from one or write one refuses it, in words that say what it
/// is, and writes nothing.
#[test]
fn what_it_answers_is_never_walked_from_or_written() {
    let g = harbour();
    let before = stored(&g);
    let node = format!("{PICTURE} UNWIND nodes AS n WITH n WHERE n.name = 'Boat'");
    let rel = format!("{PICTURE} UNWIND relationships AS n WITH n LIMIT 1");
    let ada = "MATCH (b:Boat {name: 'Ada'})";
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        g.set_chain_count_fold(columnar);
        for (of, tail) in [
            (&node, "MATCH (n) RETURN n.name AS x".to_string()),
            (&node, "MATCH (n)-->(y) RETURN y".to_string()),
            (&node, "OPTIONAL MATCH (n)--(y) RETURN y".to_string()),
            (&node, "MATCH (n)-[*1..2]->(y) RETURN y".to_string()),
            (&node, "MATCH p = shortestPath((n)-[*]->(y)) RETURN y".to_string()),
            (&node, "RETURN COUNT { (n)-->() } AS k".to_string()),
            (&node, "RETURN EXISTS { (n)-->() } AS k".to_string()),
            (&node, "RETURN [(n)-->(y) | y.name] AS k".to_string()),
            (&node, "SET n.seen = true".to_string()),
            (&node, "SET n += {seen: true}".to_string()),
            (&node, "SET n = {seen: true}".to_string()),
            (&node, "SET n:Seen".to_string()),
            (&node, "REMOVE n.name".to_string()),
            (&node, "REMOVE n:Boat".to_string()),
            (&node, "DELETE n".to_string()),
            (&node, "DETACH DELETE n".to_string()),
            (&node, "WITH collect(n) AS ns DETACH DELETE ns".to_string()),
            (&node, "CREATE (n)-[:AT]->(:Dock)".to_string()),
            (&node, "MERGE (n)-[:AT]->(:Dock)".to_string()),
            (&node, format!("{ada} CREATE (b)-[:AT]->(n)")),
            (&node, format!("{ada} SET b = n")),
            (&rel, "SET n.seen = true".to_string()),
            (&rel, "REMOVE n.name".to_string()),
            (&rel, "DELETE n".to_string()),
        ] {
            let q = format!("{of} {tail}");
            let said = match try_run(&g, &q) {
                Ok(rows) => panic!("a made-up entity was taken for a stored one: `{q}` answered {rows:?}"),
                Err(e) => e.to_string(),
            };
            assert!(
                said.contains("made up by db.schema.visualization()"),
                "a made-up entity was taken for a stored one: `{q}`: {said}"
            );
            assert_eq!(stored(&g), before, "`{q}` wrote");
        }
        // A procedure is handed none either.
        let q = format!("{node} CALL db.create.setNodeVectorProperty(n, 'v', [1.0]) RETURN 1 AS one");
        assert!(try_run(&g, &q).is_err(), "`{q}` took a made-up node");
        assert_eq!(stored(&g), before, "`{q}` wrote");
    }
}

/// It is no node of the graph: no pattern ends at it, and no id finds it.
#[test]
fn what_it_answers_is_nothing_a_match_finds() {
    let g = harbour();
    let node = format!("{PICTURE} UNWIND nodes AS n WITH n");
    let rel = format!("{PICTURE} UNWIND relationships AS n WITH n");
    for q in [
        format!("{node} MATCH (x)-->(n) RETURN x"),
        format!("{node} MATCH (x) WHERE x = n RETURN x"),
        format!("{node} MATCH (x) WHERE id(x) = id(n) RETURN x"),
        format!("{node} MATCH (x) WHERE elementId(x) = elementId(n) RETURN x"),
        format!("{rel} MATCH (x)-[n]->() RETURN x"),
        format!("{rel} MATCH (x)-[r]->() WHERE elementId(r) = elementId(n) RETURN x"),
    ] {
        let found = try_run(&g, &q);
        assert!(matches!(&found, Ok(rows) if rows.is_empty()), "a made-up entity was found: `{q}`: {found:?}");
    }
}

#[test]
fn it_is_told_by_a_negative_id_and_read_as_any_node_is() {
    let g = harbour();
    for of in ["nodes", "relationships"] {
        let q = format!("{PICTURE} UNWIND {of} AS e RETURN id(e) < 0, split(elementId(e), ':')[1] = toString(id(e))");
        let told = try_run(&g, &q);
        let negative = |r: &Vec<Value>| *r == [Value::Bool(true), Value::Bool(true)];
        assert!(
            matches!(&told, Ok(rows) if rows.len() == 3 && rows.iter().all(negative)),
            "a made-up entity is not told by a negative id: `{q}`: {told:?}"
        );
    }
    // Each has an id of its own, and the same one each time.
    let ids = |of: &str| run(&g, &format!("{PICTURE} UNWIND {of} AS e RETURN DISTINCT id(e)"));
    assert_eq!((ids("nodes").len(), ids("relationships").len()), (3, 3));
    assert_eq!(ids("nodes"), ids("nodes"));
    let read = format!(
        "{PICTURE} UNWIND nodes AS n WITH n WHERE n:Tug \
         WITH n, n {{.name}} AS m \
         RETURN n['name'], m.name, properties(n).name, keys(n), apoc.convert.toJson(n)"
    );
    assert_eq!(
        lines(&run(&g, &read)),
        ["Tug Tug Tug [constraints indexes name] {\"constraints\":[],\"indexes\":[],\"name\":\"Tug\"}"]
    );
}

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|x| x.to_string()).collect()
}

/// Under every scope it answers what it would of a graph that held only what
/// the scope shows.
#[test]
fn a_session_is_shown_nothing_it_cannot_see() {
    let g = harbour();
    let all = Visibility::all;
    let hidden = |names: &[&str]| Visibility { only: None, hidden: set(names) };
    let under = |labels: Visibility, types: Visibility, denied: &[&str], of: fn(&Graph) -> Vec<String>| {
        let scope = AccessScope { labels, types, denied_props: set(denied) };
        with_access(Some(Arc::new(scope)), || of(&g))
    };
    // A hidden end hides the relationship, and its type with it.
    let told = under(hidden(&["Tug"]), all(), &[], relationships_of);
    assert_eq!(told, ["Boat MOORED MOORED Quay"], "a relationship with a hidden end is told of");
    let told = under(hidden(&["Tug"]), all(), &[], nodes_of);
    assert_eq!(told, ["[Boat] Boat [name,tons] Int(0)", "[Quay] Quay [] Int(1)"], "a hidden label is told of");
    let told = under(all(), hidden(&["MOORED"]), &[], relationships_of);
    assert_eq!(told, ["Boat TOWS TOWS Boat", "Tug TOWS TOWS Boat"], "a hidden type is told of");
    let only = Visibility { only: Some(set(&["Quay"])), hidden: BTreeSet::new() };
    assert_eq!(under(only, all(), &[], nodes_of), ["[Quay] Quay [] Int(1)"], "a label that is not granted is told of");
    // An index or a constraint over a property it may not read is not there.
    let told = under(all(), all(), &["tons", "k"], nodes_of);
    assert_eq!(
        told,
        ["[Boat] Boat [] Int(0)", "[Quay] Quay [] Int(0)", "[Tug] Tug [] Int(0)"],
        "a rule over a denied property is told of"
    );
}

fn in_txn(g: &Graph, txn: GraphTxn, src: &str) -> GraphTxn {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, BTreeMap::new()));
    r.unwrap_or_else(|e| panic!("run `{src}`: {e:?}"));
    txn
}

/// Whether a transaction that ran `looks` and then wrote on a node nobody else
/// touches commits, where another committed `meanwhile` in between.
fn commits(looks: &str, meanwhile: &str) -> bool {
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
}

/// A statement that reads nothing of the graph: the control.
const LOOKS_AT_NOTHING: &str = "RETURN 1 AS one";
const LOOKS: &str = "CALL db.schema.visualization()";

/// A transaction that wrote on what it told is refused where another made the
/// first node of a label, or a relationship, it would have told of.
#[test]
fn what_it_did_not_find_is_not_made_behind_a_transactions_back() {
    let raft = "CREATE (:Raft {k: 3})";
    let moors = "MATCH (b:Boat), (q:Quay) CREATE (b)-[:MOORED]->(q)";
    for meanwhile in [raft, moors] {
        assert!(commits(LOOKS_AT_NOTHING, meanwhile), "the rig refuses whatever is asked: {meanwhile}");
    }
    assert!(!commits(LOOKS, raft), "a label came into use behind the back of what read every one");
    assert!(!commits(LOOKS, moors), "a relationship was made behind the back of what read every one");
}

/// And where another gave a node that was there a label no node had: no node is
/// made, and the label had no members to be counted among.
#[test]
fn a_label_it_did_not_find_is_not_given_behind_a_transactions_back() {
    let paints = "MATCH (q:Quay) SET q:Painted";
    assert!(commits(LOOKS_AT_NOTHING, paints), "the rig refuses whatever is asked: {paints}");
    assert!(!commits(LOOKS, paints), "a node was given a label behind the back of what read which each has");
}

/// It tells of labels, not of values: another that sets a property of a node no
/// relationship joins changed nothing it read, and both commit.
#[test]
fn a_property_set_meanwhile_refuses_nothing_that_read_the_labels() {
    let sets = "MATCH (q:Quay) SET q.k = 3";
    assert!(commits(LOOKS_AT_NOTHING, sets), "the rig refuses whatever is asked: {sets}");
    assert!(commits(LOOKS, sets), "a commit that changed no label refused what read the labels alone");
}
