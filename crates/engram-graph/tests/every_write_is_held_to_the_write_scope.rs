#![allow(clippy::disallowed_methods)]
//! The write choke point (remediation plan H3): every graph mutation
//! primitive — create a node or a relationship, set or remove a property, add
//! or remove a label, delete a node or a relationship — holds what it is about
//! to write to the statement's write scope, whichever planner, procedure or
//! caller reached it. A refusal is `Forbidden`, naming the label, type or
//! property; nothing is skipped silently. An unrestricted scope installs
//! nothing, and changes nothing.

use std::collections::BTreeSet;
use std::sync::Arc;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, RunError, Visibility, WriteScope, run_query, with_write_scope};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|s| s.to_string()).collect()
}

fn run(g: &Graph, w: Option<&Arc<WriteScope>>, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    with_write_scope(w.cloned(), || run_query(g, &parsed, Default::default())).map(|r| r.rows)
}

fn ok(g: &Graph, w: Option<&Arc<WriteScope>>, q: &str) -> Vec<Vec<Value>> {
    run(g, w, q).unwrap_or_else(|e| panic!("{q}: {e}"))
}

fn refused(g: &Graph, w: &Arc<WriteScope>, q: &str, named: &str) {
    match run(g, Some(w), q) {
        Ok(rows) => panic!("{q} was written: {rows:?}"),
        Err(RunError::Forbidden(m)) => assert!(m.contains(named), "{q}: the refusal names {named}: {m}"),
        Err(e) => panic!("{q}: refused, but not as Forbidden: {e:?}"),
    }
}

/// ann and bob are people, ann knows bob and pays the payroll node.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    ok(
        &g,
        None,
        "CREATE (ann:Person {name: 'ann', ssn: 1}), (bob:Person {name: 'bob'}), (pay:Payroll {name: 'pay'}), \
         (ann)-[:KNOWS]->(bob), (ann)-[:MOORS_AT]->(pay)",
    );
    g
}

/// Everything the graph holds, to show a refusal wrote nothing.
fn everything(g: &Graph) -> Vec<Vec<Value>> {
    ok(g, None, "MATCH (n) OPTIONAL MATCH (n)-[r]->() RETURN n, r ORDER BY id(n), id(r)")
}

fn scope(labels: Visibility, types: Visibility, denied: &[&str], may_delete: bool) -> Arc<WriteScope> {
    Arc::new(WriteScope { labels, types, denied_props: set(denied), may_delete })
}

fn hide(xs: &[&str]) -> Visibility {
    Visibility { only: None, hidden: set(xs) }
}

fn only(xs: &[&str]) -> Visibility {
    Visibility { only: Some(set(xs)), hidden: BTreeSet::new() }
}

#[test]
fn every_mutation_primitive_is_held_to_the_write_scope() {
    let g = graph();
    let w = scope(hide(&["Payroll"]), hide(&["MOORS_AT"]), &["ssn"], true);
    let before = everything(&g);
    for (q, named) in [
        // set and remove a property
        ("MATCH (n:Payroll) SET n.x = 1", "Payroll"),
        ("MATCH (n:Payroll) REMOVE n.name", "Payroll"),
        ("MATCH (n:Person {name: 'ann'}) SET n.ssn = 2", "ssn"),
        ("MATCH (n:Person {name: 'ann'}) REMOVE n.ssn", "ssn"),
        ("MATCH ()-[r:MOORS_AT]->() SET r.amount = 1", "MOORS_AT"),
        ("MATCH ()-[r:KNOWS]->() SET r.ssn = 1", "ssn"),
        // add and remove a label
        ("MATCH (n:Payroll) SET n:Audited", "Payroll"),
        ("MATCH (n:Payroll) REMOVE n:Payroll", "Payroll"),
        ("MATCH (n:Person {name: 'bob'}) SET n:Payroll", "Payroll"),
        // create a node or a relationship
        ("CREATE (:Payroll)", "Payroll"),
        ("CREATE (:Person {ssn: 3})", "ssn"),
        ("MATCH (a {name: 'bob'}), (b {name: 'ann'}) CREATE (a)-[:MOORS_AT]->(b)", "MOORS_AT"),
        ("MATCH (a {name: 'bob'}), (b {name: 'ann'}) CREATE (a)-[:KNOWS {ssn: 1}]->(b)", "ssn"),
        ("MERGE (n:Payroll {name: 'other'})", "Payroll"),
        // delete a node or a relationship
        ("MATCH (n:Payroll) DETACH DELETE n", "Payroll"),
        ("MATCH ()-[r:MOORS_AT]->() DELETE r", "MOORS_AT"),
        // a DETACH that would take a denied relationship with it
        ("MATCH (n:Person {name: 'ann'}) DETACH DELETE n", "MOORS_AT"),
        // give a node an imported identity (ledger L-2348)
        ("MATCH (n:Payroll) CALL engram.identity.adopt(n, '4:neo:9')", "Payroll"),
    ] {
        refused(&g, &w, q, named);
    }
    assert_eq!(everything(&g), before, "nothing was written");
    assert!(!g.has_imported_identities(), "no identity was adopted");
    // A DETACH that would take a denied relationship takes none, where no transaction
    // carries the statement as well: under bulk ingest each delete is made for good. An
    // allowed one comes before the denied whichever way round they are taken, so that a
    // refusal at the denied one's own delete would leave it gone.
    let hub = Graph::new(Store::new(), Realm(7), Namespace(1));
    for t in ["KNOWS", "MOORS_AT", "LIKES"] {
        ok(&hub, None, &format!("MERGE (n:Person {{name: 'ann'}}) CREATE (n)-[:{t}]->(:Person {{name: '{t}'}})"));
    }
    let before = everything(&hub);
    assert_eq!(before.iter().filter(|r| r[1] != Value::Null).count(), 3, "the premise: three relationships: {before:?}");
    hub.set_bulk_ingest(true).expect("no transaction carries a delete");
    refused(&hub, &w, "MATCH (n:Person {name: 'ann'}) DETACH DELETE n", "MOORS_AT");
    hub.set_bulk_ingest(false).expect("as before");
    assert_eq!(everything(&hub), before, "nothing was written by a DETACH refused at one of its relationships");
    // What the scope does not name, it writes.
    ok(&g, Some(&w), "MATCH (n:Person {name: 'bob'}) CALL engram.identity.adopt(n, '4:neo:2')");
    assert_eq!(ok(&g, None, "MATCH (n {name: 'bob'}) RETURN elementId(n)"), vec![vec![Value::Str("4:neo:2".into())]]);
    ok(&g, Some(&w), "MATCH (n:Person {name: 'bob'}) SET n.age = 3, n:Staff");
    ok(&g, Some(&w), "MATCH (a {name: 'bob'}), (b {name: 'ann'}) CREATE (a)-[:KNOWS {since: 1}]->(b)");
    ok(&g, Some(&w), "MATCH (n:Person {name: 'bob'}) REMOVE n:Staff");
    assert_eq!(ok(&g, None, "MATCH (n {name: 'bob'})-[r:KNOWS]->() RETURN n.age, r.since"), vec![vec![
        Value::Int(3),
        Value::Int(1)
    ]]);
}

#[test]
fn a_grant_on_some_labels_or_types_writes_only_those() {
    let g = graph();
    let people = scope(only(&["Person"]), only(&[]), &[], true);
    ok(&g, Some(&people), "MATCH (n:Person {name: 'bob'}) SET n.age = 4");
    ok(&g, Some(&people), "CREATE (:Person:Staff {name: 'cy'})");
    refused(&g, &people, "CREATE (:Company)", "Company");
    refused(&g, &people, "CREATE ()", "no label");
    refused(&g, &people, "MATCH (n:Payroll) SET n.x = 1", "Payroll");
    refused(&g, &people, "MATCH (a {name: 'ann'}), (b {name: 'bob'}) CREATE (a)-[:KNOWS]->(b)", "KNOWS");
    refused(&g, &people, "MATCH (n:Person {name: 'bob'}) REMOVE n:Person", "Person");
    let knows = scope(only(&[]), only(&["KNOWS"]), &[], true);
    ok(&g, Some(&knows), "MATCH (a {name: 'bob'}), (b {name: 'ann'}) CREATE (a)-[:KNOWS]->(b)");
    ok(&g, Some(&knows), "MATCH ()-[r:KNOWS]->() SET r.w = 1");
    refused(&g, &knows, "MATCH ()-[r:MOORS_AT]->() SET r.w = 1", "MOORS_AT");
    refused(&g, &knows, "MATCH (n:Person) SET n.w = 1", "Person");
}

/// `may_delete` false: a delete of anything is refused, by the primitive,
/// however the statement reached it — a relationship, a node, a detach, a
/// path, a `FOREACH`.
#[test]
fn a_scope_without_delete_deletes_nothing() {
    let g = graph();
    let keep = scope(Visibility::all(), Visibility::all(), &[], false);
    let before = everything(&g);
    for q in [
        "MATCH ()-[r:KNOWS]->() DELETE r",
        "MATCH (n:Payroll) DETACH DELETE n",
        "CREATE (n:Temp) DELETE n",
        "MATCH p = (:Person {name: 'ann'})-[:KNOWS]->() DETACH DELETE p",
        "MATCH (n:Person {name: 'bob'}) FOREACH (x IN [n] | DETACH DELETE x)",
    ] {
        refused(&g, &keep, q, "delete");
    }
    // The create in `CREATE (n:Temp) DELETE n` ran before the refusal: the
    // engine API autocommits each primitive, and only a transaction — the
    // server's serialisable autocommit — makes a statement all or nothing.
    ok(&g, None, "MATCH (n:Temp) DELETE n");
    assert_eq!(everything(&g), before, "nothing was deleted");
    ok(&g, Some(&keep), "MATCH (n:Person {name: 'bob'}) SET n.age = 5");
    let may = scope(Visibility::all(), Visibility::all(), &[], true);
    ok(&g, Some(&may), "MATCH ()-[r:KNOWS]->() DELETE r");
    assert_eq!(ok(&g, None, "MATCH ()-[r:KNOWS]->() RETURN count(r)"), vec![vec![Value::Int(0)]]);
}

/// An algorithm's write mode writes through the same primitive, so a denied
/// property is refused there too, by name, at its first node.
#[test]
fn an_algorithm_writing_a_denied_property_is_refused_by_name() {
    let g = graph();
    let w = scope(Visibility::all(), Visibility::all(), &["deg"], true);
    refused(&g, &w, "CALL engram.algo.degree.write({writeProperty: 'deg'})", "deg");
    assert_eq!(ok(&g, None, "MATCH (n) WHERE n.deg IS NOT NULL RETURN count(n)"), vec![vec![Value::Int(0)]]);
    ok(&g, Some(&w), "CALL engram.algo.degree.write({writeProperty: 'degree'})");
    assert_eq!(ok(&g, None, "MATCH (n) WHERE n.degree IS NOT NULL RETURN count(n)"), vec![vec![Value::Int(3)]]);
}

#[test]
fn an_unrestricted_write_scope_installs_nothing_and_changes_nothing() {
    let plain = graph();
    let scoped = graph();
    let open = Arc::new(WriteScope::unrestricted());
    for q in [
        "MATCH (n:Person {name: 'ann'}) SET n.age = 1",
        "CREATE (:Payroll {name: 'more'})",
        "MATCH (a {name: 'bob'}), (b {name: 'ann'}) CREATE (a)-[:MOORS_AT]->(b)",
        "MATCH (n:Person {name: 'bob'}) SET n:Staff REMOVE n:Staff",
        "MATCH (n:Payroll) DETACH DELETE n",
    ] {
        let (a, ta) = engram_observe::with_trace(|| run(&plain, None, q).map_err(|e| e.to_string()));
        let (b, tb) = engram_observe::with_trace(|| run(&scoped, Some(&open), q).map_err(|e| e.to_string()));
        assert!(a.is_ok(), "{q}: {a:?}");
        assert_eq!(a, b, "{q}: an unrestricted write scope changed the answer");
        assert_eq!(ta.digest(), tb.digest(), "{q}: an unrestricted write scope changed the trace");
    }
    assert_eq!(everything(&plain), everything(&scoped));
}
