#![allow(clippy::disallowed_methods)]
//! Authorization below the statement (security milestone §4.5, step 9): a
//! hidden label's nodes, or a hidden type's relationships, are bound by no
//! pattern whichever planner answers, nor handed to the statement as a
//! parameter; a denied property is absent in the final `RETURN` and refused by
//! name everywhere else; and an unrestricted scope changes nothing at all.

use std::collections::BTreeSet;
use std::sync::Arc;

use engram_cypher::{Value, parse_statement};
use engram_graph::{AccessScope, Graph, ScopedExec, Visibility, run_query, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|s| s.to_string()).collect()
}

fn scope(hidden_labels: &[&str], only_labels: Option<&[&str]>, hidden_types: &[&str], denied: &[&str]) -> Arc<AccessScope> {
    Arc::new(AccessScope {
        labels: Visibility {
            only: only_labels.map(set),
            hidden: set(hidden_labels),
        },
        types: Visibility {
            only: None,
            hidden: set(hidden_types),
        },
        denied_props: set(denied),
    })
}

fn run(g: &Graph, s: Option<&Arc<AccessScope>>, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let parsed = parse_statement(q).map_err(|e| e.to_string())?;
    with_access(s.cloned(), || run_query(g, &parsed, Default::default()))
        .map(|r| r.rows)
        .map_err(|e| e.to_string())
}

fn ok(g: &Graph, s: Option<&Arc<AccessScope>>, q: &str) -> Vec<Vec<Value>> {
    run(g, s, q).unwrap_or_else(|e| panic!("{q}: {e}"))
}

fn int(v: i64) -> Vec<Vec<Value>> {
    vec![vec![Value::Int(v)]]
}

/// ann, bob and cy are people; spy is a person who is also a secret; vault is
/// a secret; acme a company; one node has no label. ann knows spy, spy knows
/// bob; ann knows cy through a hidden relationship type; everyone works at
/// acme.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    ok(
        &g,
        None,
        "CREATE (ann:Person {name: 'ann', salary: 10}), (bob:Person {name: 'bob', salary: 20}), \
         (cy:Person {name: 'cy', salary: 30}), (spy:Person:Secret {name: 'spy', salary: 99}), \
         (vault:Secret {name: 'vault'}), (acme:Company {name: 'acme'}), ({name: 'nobody'}), \
         (ann)-[:KNOWS]->(spy), (spy)-[:KNOWS]->(bob), (ann)-[:COVERT]->(cy), \
         (ann)-[:WORKS_AT]->(acme), (bob)-[:WORKS_AT]->(acme), (cy)-[:WORKS_AT]->(acme)",
    );
    g
}

fn names(rows: &[Vec<Value>]) -> Vec<String> {
    let mut out: Vec<String> = rows
        .iter()
        .map(|r| match &r[0] {
            Value::Str(s) => s.clone(),
            other => format!("{other:?}"),
        })
        .collect();
    out.sort();
    out
}

#[test]
fn a_hidden_label_is_bound_by_no_pattern_whichever_way_it_is_reached() {
    let g = graph();
    let s = scope(&["Secret"], None, &[], &[]);
    let s = Some(&s);
    // Scans, with and without the label, and a node with the hidden label
    // among others.
    assert_eq!(ok(&g, s, "MATCH (n) RETURN count(n)"), int(5), "7 nodes, 2 of them secret");
    assert_eq!(ok(&g, s, "MATCH (n:Secret) RETURN count(n)"), int(0));
    assert_eq!(names(&ok(&g, s, "MATCH (n:Person) RETURN n.name")), ["ann", "bob", "cy"]);
    // Through anonymous and variable-length hops: the only way from ann to
    // bob runs through spy.
    assert!(ok(&g, s, "MATCH (a {name: 'ann'})-->()-->(b {name: 'bob'}) RETURN b.name").is_empty());
    assert!(ok(&g, s, "MATCH (a {name: 'ann'})-[*2]->(b {name: 'bob'}) RETURN b.name").is_empty());
    // Two hops through visible nodes still answer: ann, cy, acme.
    assert_eq!(names(&ok(&g, s, "MATCH (a {name: 'ann'})-->()-->(b) RETURN b.name")), ["acme"]);
    assert!(ok(&g, s, "MATCH p = (a {name: 'ann'})-[*1..3]->(b {name: 'bob'}) RETURN p").is_empty());
    // In predicates, subqueries and comprehensions.
    assert_eq!(ok(&g, s, "MATCH (a {name: 'ann'}) RETURN exists((a)-[:KNOWS]->())"), vec![vec![Value::Bool(false)]]);
    assert_eq!(ok(&g, s, "MATCH (a {name: 'ann'}) RETURN EXISTS { MATCH (a)-->(x:Secret) }"), vec![vec![Value::Bool(false)]]);
    assert_eq!(ok(&g, s, "MATCH (a {name: 'ann'}) RETURN COUNT { (a)-->() }"), int(2), "cy and acme, not spy");
    assert_eq!(
        ok(&g, s, "MATCH (a {name: 'ann'}) RETURN size([(a)-->(x) | x.name])"),
        int(2)
    );
    assert_eq!(
        ok(&g, s, "MATCH (a {name: 'ann'}) OPTIONAL MATCH (a)-[:KNOWS]->(x) RETURN x"),
        vec![vec![Value::Null]],
        "an optional match that finds only a hidden node finds nothing"
    );
    assert_eq!(
        ok(&g, s, "MATCH (a {name: 'ann'}) CALL { WITH a MATCH (a)-->(x) RETURN count(x) AS n } RETURN n"),
        int(2)
    );
    // The engine's own names never become columns.
    let rows = ok(&g, s, "MATCH (n:Person)-[:WORKS_AT]->(c) RETURN * ORDER BY n.name");
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].len(), 2, "n and c, and no path the engine named: {:?}", rows[0]);
    // Without a scope, everything is there.
    assert_eq!(ok(&g, None, "MATCH (n) RETURN count(n)"), int(7));
    assert_eq!(names(&ok(&g, None, "MATCH (a {name: 'ann'})-->()-->(b) RETURN b.name")), ["acme", "bob"]);
}

#[test]
fn a_session_that_sees_only_some_labels_sees_nothing_else() {
    let g = graph();
    let s = scope(&[], Some(&["Person"]), &[], &[]);
    let s = Some(&s);
    assert_eq!(ok(&g, s, "MATCH (n) RETURN count(n)"), int(4), "the four people, spy included");
    assert_eq!(ok(&g, s, "MATCH (n:Company) RETURN count(n)"), int(0));
    assert_eq!(ok(&g, s, "MATCH (n) WHERE n.name = 'nobody' RETURN n"), Vec::<Vec<Value>>::new(), "an unlabeled node is no person");
    assert_eq!(ok(&g, s, "MATCH ()-[:WORKS_AT]->() RETURN count(*)"), int(0), "acme is no person");
    // A label the pattern names settles nothing by itself: spy is a Person
    // as well as a Secret, and the vault is only a Secret.
    assert_eq!(names(&ok(&g, s, "MATCH (n:Secret) RETURN n.name")), ["spy"]);
    assert_eq!(ok(&g, s, "MATCH (n:Person) RETURN count(n)"), int(4));
}

#[test]
fn a_session_that_sees_only_some_relationship_types_traverses_nothing_else() {
    let g = graph();
    let s = Arc::new(AccessScope {
        types: Visibility {
            only: Some(set(&["KNOWS"])),
            hidden: BTreeSet::new(),
        },
        ..AccessScope::default()
    });
    let s = Some(&s);
    assert_eq!(ok(&g, s, "MATCH ()-[r]->() RETURN count(r)"), int(2));
    assert_eq!(ok(&g, s, "MATCH ()-[:KNOWS]->() RETURN count(*)"), int(2));
    assert_eq!(ok(&g, s, "MATCH ()-[:WORKS_AT]->() RETURN count(*)"), int(0));
    assert_eq!(ok(&g, s, "MATCH ()-[:KNOWS|WORKS_AT]->() RETURN count(*)"), int(2));
    assert_eq!(ok(&g, s, "MATCH (a {name: 'ann'})-[*1..3]->(b) RETURN count(b)"), int(2), "spy, then bob");
}

#[test]
fn a_hidden_relationship_type_is_traversed_by_no_pattern() {
    let g = graph();
    let s = scope(&[], None, &["COVERT"], &[]);
    let s = Some(&s);
    assert_eq!(ok(&g, s, "MATCH ()-[r]->() RETURN count(r)"), int(5), "six relationships, one covert");
    assert_eq!(ok(&g, s, "MATCH ()-[:COVERT]->() RETURN count(*)"), int(0));
    assert_eq!(ok(&g, s, "MATCH ()-[r:KNOWS|COVERT]->() RETURN count(r)"), int(2), "a list naming it holds the rest");
    assert!(ok(&g, s, "MATCH (a {name: 'ann'})-[*1]->(c {name: 'cy'}) RETURN c").is_empty());
    assert_eq!(names(&ok(&g, s, "MATCH (a {name: 'ann'})-->(x) RETURN x.name")), ["acme", "spy"]);
}

#[test]
fn a_restricted_session_is_refused_what_it_cannot_hold_to_its_scope() {
    let g = graph();
    let s = scope(&["Secret"], None, &["COVERT"], &[]);
    let s = Some(&s);
    for q in [
        "MATCH p = shortestPath((a {name: 'ann'})-[*]-(b {name: 'bob'})) RETURN p",
        "MERGE (n:Person {name: 'dee'})",
        "MATCH (n {name: 'cy'}) DETACH DELETE n",
        "CALL db.labels()",
        "CREATE (:Secret {name: 'x'})",
        "MATCH (n {name: 'cy'}) SET n:Secret",
        "MATCH (a {name: 'ann'}), (b {name: 'bob'}) CREATE (a)-[:COVERT]->(b)",
    ] {
        let e = run(&g, s, q).expect_err(q);
        assert!(e.contains("refused to a session"), "{q}: {e}");
    }
    // A plain DELETE of a visible node joined by a hidden relationship is
    // refused as still connected — which tells the session some relationship
    // exists, and nothing about it. That is the documented disclosure; the
    // alternative, deleting it unseen, would be worse.
    let e = run(&g, s, "MATCH (n {name: 'cy'}) DELETE n").expect_err("cy is still joined by COVERT");
    assert!(e.contains("relationship"), "{e}");
    assert_eq!(ok(&g, None, "MATCH (n {name: 'cy'}) RETURN count(n)"), int(1));
    // What it can hold, it may do.
    ok(&g, s, "CREATE (:Person {name: 'dee'})");
    ok(&g, s, "MATCH (n {name: 'dee'}) SET n.age = 4");
    assert_eq!(ok(&g, None, "MATCH (n {name: 'dee'}) RETURN n.age"), int(4));
}

/// A SEARCH clause binds the rows its index returns, which no pattern
/// matched, and reads whatever its index covers, which the scope's rewrite
/// cannot see from the statement. Until it is held to the scope as a pattern
/// is, it is refused by name, before it runs, to a session that hides a label
/// or a type and to one denied a property — each told which it is — and is
/// answered to one held to nothing.
#[test]
fn a_search_clause_is_refused_to_a_session_held_to_a_scope() {
    let g = graph();
    let ddl = engram_cypher::parse_any("CREATE FULLTEXT INDEX names FOR (n:Person) ON EACH [n.name]").expect("ddl");
    engram_graph::run_stmt(&g, &ddl, std::collections::BTreeMap::new()).expect("index");
    let q = "MATCH (n:Person) SEARCH n IN (FULLTEXT INDEX names FOR 'bob' LIMIT 2) RETURN n.name";
    // The control: with no scope, and with one that restricts nothing.
    let open = Arc::new(AccessScope::unrestricted());
    for s in [None, Some(&open)] {
        assert_eq!(names(&ok(&g, s, q)), ["bob"]);
    }
    let rows = "is refused to a session that sees only some labels or relationship types";
    for (who, s, why) in [
        ("hiding a label", scope(&["Secret"], None, &[], &[]), rows),
        ("seeing only some labels", scope(&[], Some(&["Person", "Company"]), &[], &[]), rows),
        ("hiding a type", scope(&[], None, &["COVERT"], &[]), rows),
        ("denying a property", scope(&[], None, &[], &["salary"]), "is refused to a session that may not read every property"),
    ] {
        let e = run(&g, Some(&s), q).expect_err(who);
        assert!(e.starts_with("SEARCH") && e.contains(why), "a session {who}: refused, but not by name: {e}");
    }
}

/// `startNode` and `endNode` fetch a node by the id a relationship value
/// carries. A relationship the engine bound carries only ids the session
/// could reach, but a parameter is a value its caller built, and through the
/// engine API a caller could build one naming any node — the shape the
/// posture review found (H2): `UNWIND $rels AS r RETURN endNode(r)` over
/// sequential ids. A restricted session is refused the value by name before
/// anything runs, and the fetch holds its node to the scope besides (the
/// unit test beside `node_by_id` in `interp.rs`). A hidden node is not there,
/// however its id was learned.
#[test]
fn end_node_of_a_relationship_never_returns_a_hidden_node() {
    let g = graph();
    let id_of = |name: &str| match &ok(&g, None, &format!("MATCH (n {{name: '{name}'}}) RETURN id(n)"))[0][0] {
        Value::Int(i) => *i as u64,
        other => panic!("{name}: {other:?}"),
    };
    let (ann, bob, spy, vault, acme, nobody) =
        (id_of("ann"), id_of("bob"), id_of("spy"), id_of("vault"), id_of("acme"), id_of("nobody"));
    let forged = |src: u64, dst: u64| Value::Rel {
        id: 0,
        src,
        dst,
        rel_type: "KNOWS".into(),
        props: std::collections::BTreeMap::new(),
    };
    let with = |s: Option<&Arc<AccessScope>>, q: &str, v: Value| -> Result<Vec<Vec<Value>>, String> {
        let parsed = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        let params = [("r".to_string(), v)].into_iter().collect();
        with_access(s.cloned(), || run_query(&g, &parsed, params))
            .map(|r| r.rows)
            .map_err(|e| e.to_string())
    };
    let name = |n: &str| Ok(vec![vec![Value::Str(n.into())]]);

    // The review's shape: a relationship to every id in turn.
    let every: Vec<Value> = (0..16).map(|dst| forged(ann, dst)).collect();
    let unwind = "UNWIND $r AS r WITH endNode(r) AS n WHERE n IS NOT NULL RETURN n.name";
    // A session that may not see secrets, and one granted only people — the
    // company and the unlabeled node are hidden from it, the spy is not.
    let secret = scope(&["Secret"], None, &[], &[]);
    let people = scope(&[], Some(&["Person"]), &[], &[]);
    for (who, s) in [("secret", &secret), ("people", &people)] {
        for (what, q, v) in [
            ("every id in turn", unwind, Value::List(every.clone().into())),
            ("the spy, through endNode", "RETURN endNode($r)", forged(ann, spy)),
            ("the vault's name", "RETURN endNode($r).name", forged(ann, vault)),
            ("the spy, through startNode", "RETURN startNode($r).name", forged(spy, ann)),
            ("the company", "RETURN endNode($r)", forged(ann, acme)),
            ("the unlabeled node", "RETURN endNode($r)", forged(ann, nobody)),
            // Refused whatever it names: a refusal only for the hidden ones
            // would say which ids those are.
            ("a visible node", "RETURN endNode($r).name", forged(ann, bob)),
        ] {
            let e = with(Some(s), q, v).err().unwrap_or_else(|| panic!("{who}: {what} was answered"));
            assert!(e.contains("an entity passed as a parameter"), "{who}: {what}: {e}");
        }
    }
    // The control: a scope that hides no row, and no scope at all, take the
    // same values, and they reach every node.
    let salary = scope(&[], None, &[], &["salary"]);
    assert_eq!(with(Some(&salary), "RETURN endNode($r).name", forged(ann, spy)), name("spy"));
    assert_eq!(with(None, "RETURN endNode($r).name", forged(ann, spy)), name("spy"));
    assert_eq!(
        names(&with(None, unwind, Value::List(every.into())).expect("no scope")),
        ["acme", "ann", "bob", "cy", "nobody", "spy", "vault"]
    );
}

/// A node or relationship value a caller built names whatever id it chose,
/// and claims whatever labels or type it likes. A write lands on the id, so
/// `WITH $n AS x REMOVE x:Secret` over a forged node took the hidden label off
/// the vault, and `SET r.since = 1` wrote to a hidden relationship. A
/// restricted session is refused an entity passed as a parameter, by name,
/// before anything runs — as Bolt refuses one on the wire — wherever the
/// parameter holds it.
#[test]
fn a_restricted_session_cannot_write_to_a_hidden_node_by_id() {
    let g = graph();
    let id_of = |q: &str| match &ok(&g, None, q)[0][0] {
        Value::Int(i) => *i as u64,
        other => panic!("{q}: {other:?}"),
    };
    let (ann, cy, vault) = (
        id_of("MATCH (n {name: 'ann'}) RETURN id(n)"),
        id_of("MATCH (n {name: 'cy'}) RETURN id(n)"),
        id_of("MATCH (n {name: 'vault'}) RETURN id(n)"),
    );
    let covert = id_of("MATCH ()-[r:COVERT]->() RETURN id(r)");
    // Each claims to be something the session may see.
    let node = Value::Node {
        id: vault,
        labels: vec!["Person".into()],
        props: std::collections::BTreeMap::new(),
    };
    let rel = Value::Rel {
        id: covert,
        src: ann,
        dst: cy,
        rel_type: "KNOWS".into(),
        props: std::collections::BTreeMap::new(),
    };
    let path = Value::Path(vec![node.clone()].into());
    let in_list = |v: &Value| Value::List(vec![v.clone()].into());
    let in_map = |v: &Value| Value::Map([("inner".to_string(), in_list(v))].into_iter().collect());
    let with = |s: Option<&Arc<AccessScope>>, q: &str, v: Value| -> Result<Vec<Vec<Value>>, String> {
        let parsed = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        let params = [("p".to_string(), v)].into_iter().collect();
        with_access(s.cloned(), || run_query(&g, &parsed, params))
            .map(|r| r.rows)
            .map_err(|e| e.to_string())
    };

    let secret = scope(&["Secret"], None, &["COVERT"], &[]);
    let s = Some(&secret);
    for (q, v) in [
        ("WITH $p AS x REMOVE x:Secret", node.clone()),
        ("WITH $p AS x SET x.name = 'mallory'", node.clone()),
        ("WITH $p AS x SET x:Person", node.clone()),
        ("WITH $p AS x DELETE x", node.clone()),
        ("MATCH (a {name: 'ann'}) WITH a, $p AS x CREATE (a)-[:KNOWS]->(x)", node.clone()),
        ("WITH $p AS r SET r.since = 1", rel.clone()),
        ("WITH $p AS r DELETE r", rel.clone()),
        ("UNWIND nodes($p) AS x SET x.name = 'mallory'", path.clone()),
        ("UNWIND $p AS x SET x.name = 'mallory'", in_list(&node)),
        ("UNWIND $p.inner AS x SET x.name = 'mallory'", in_map(&node)),
    ] {
        let e = with(s, q, v).err().unwrap_or_else(|| panic!("`{q}` wrote through a forged entity"));
        assert!(e.contains("an entity passed as a parameter"), "{q}: {e}");
        assert!(e.contains("elementId()"), "the refusal says how to name one instead: {e}");
    }
    // Nothing was written.
    assert_eq!(
        ok(&g, None, "MATCH (n {name: 'vault'}) RETURN labels(n)"),
        vec![vec![Value::List(vec![Value::Str("Secret".into())].into())]]
    );
    assert_eq!(ok(&g, None, "MATCH ()-[r:COVERT]->() RETURN r.since"), vec![vec![Value::Null]]);
    assert_eq!(ok(&g, None, "MATCH (a {name: 'ann'})-[r:KNOWS]->(b) RETURN count(r)"), int(1));
    // A session granted only some labels is held the same way.
    let people = scope(&[], Some(&["Person"]), &[], &[]);
    let e = with(Some(&people), "WITH $p AS x SET x.name = 'mallory'", node.clone()).expect_err("only people");
    assert!(e.contains("an entity passed as a parameter"), "{e}");
    // What the session names by element id, it still reaches — and a
    // scope that restricts only properties, or none, takes an entity as
    // before: neither can reach a node it may not see.
    let eid = match &ok(&g, None, "MATCH (n {name: 'cy'}) RETURN elementId(n)")[0][0] {
        Value::Str(e) => Value::Str(e.clone()),
        other => panic!("{other:?}"),
    };
    with(s, "MATCH (x) WHERE elementId(x) = $p SET x.age = 5", eid).expect("cy, by element id");
    assert_eq!(ok(&g, None, "MATCH (n {name: 'cy'}) RETURN n.age"), int(5));
    let salary = scope(&[], None, &[], &["salary"]);
    let cy_node = Value::Node {
        id: cy,
        labels: vec!["Person".into()],
        props: std::collections::BTreeMap::new(),
    };
    with(Some(&salary), "WITH $p AS x SET x.age = 6", cy_node.clone()).expect("a property-only scope");
    with(None, "WITH $p AS x SET x.age = 7", cy_node).expect("no scope");
    assert_eq!(ok(&g, None, "MATCH (n {name: 'cy'}) RETURN n.age"), int(7));

    // Beneath the statement, the graph's own mutation primitives hold their
    // target to the scope too (the write choke point, H3): whatever reaches
    // one with a hidden entity's id — a planner, a procedure, an engine-API
    // caller — is refused by name and writes nothing.
    let bob = id_of("MATCH (n {name: 'bob'}) RETURN id(n)");
    let works = id_of("MATCH (:Person {name: 'ann'})-[r:WORKS_AT]->() RETURN id(r)");
    let none = std::collections::BTreeMap::new();
    type Primitive<'a> = &'a dyn Fn() -> Result<(), engram_graph::GraphError>;
    let under = |f: Primitive<'_>| with_access(Some(Arc::clone(&secret)), f);
    let attempts: [(&str, Primitive<'_>); 8] = [
        ("set a hidden node's property", &|| g.set_prop(true, vault, "name", &Value::Str("mallory".into()))),
        ("remove a hidden node's property", &|| g.set_prop(true, vault, "name", &Value::Null)),
        ("take a hidden node's label off", &|| g.remove_labels(vault, &["Secret".into()])),
        ("label a hidden node", &|| g.add_labels(vault, &["Person".into()])),
        ("delete a hidden node", &|| g.delete_node(vault, true)),
        ("set a hidden relationship's property", &|| g.set_prop(false, covert, "since", &Value::Int(1))),
        ("delete a hidden relationship", &|| g.delete_rel(covert)),
        ("join a visible node to a hidden one", &|| g.create_rel(ann, "KNOWS", vault, &none).map(|_| ())),
    ];
    for (what, f) in attempts {
        match under(f) {
            Ok(()) => panic!("the choke point let a restricted session {what}"),
            Err(e) => assert!(e.to_string().contains("cannot see"), "{what}: refused by name: {e}"),
        }
    }
    assert_eq!(
        ok(&g, None, "MATCH (n {name: 'vault'}) RETURN labels(n), n.name"),
        vec![vec![Value::List(vec![Value::Str("Secret".into())].into()), Value::Str("vault".into())]],
        "the vault is as it was"
    );
    assert_eq!(ok(&g, None, "MATCH ()-[r:COVERT]->() RETURN r.since"), vec![vec![Value::Null]]);
    assert_eq!(ok(&g, None, "MATCH (a {name: 'ann'})-[:KNOWS]->(b) RETURN count(b)"), int(1));
    // The control: the same primitives reach what the session sees.
    under(&|| g.set_prop(true, bob, "age", &Value::Int(3))).expect("bob is visible");
    under(&|| g.set_prop(false, works, "since", &Value::Int(2))).expect("ann works at acme, and both are visible");
}

/// The read half of the same shape: a traversal starts from the id a node
/// value carries, and the rewrite's visibility condition reads the labels the
/// value claims. So `WITH $n AS x MATCH (x)-->(y)` over a forged node walked
/// out of the hidden vault. Refused like the write.
#[test]
fn a_restricted_session_cannot_start_a_traversal_from_a_hidden_node_by_id() {
    let g = graph();
    ok(&g, None, "MATCH (v {name: 'vault'}), (b {name: 'bob'}) CREATE (v)-[:KNOWS]->(b)");
    let vault = match &ok(&g, None, "MATCH (n {name: 'vault'}) RETURN id(n)")[0][0] {
        Value::Int(i) => *i as u64,
        other => panic!("{other:?}"),
    };
    let node = Value::Node {
        id: vault,
        labels: vec!["Person".into()],
        props: std::collections::BTreeMap::new(),
    };
    let with = |s: Option<&Arc<AccessScope>>, q: &str| -> Result<Vec<Vec<Value>>, String> {
        let parsed = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        let params = [("p".to_string(), node.clone())].into_iter().collect();
        with_access(s.cloned(), || run_query(&g, &parsed, params))
            .map(|r| r.rows)
            .map_err(|e| e.to_string())
    };
    let secret = scope(&["Secret"], None, &[], &[]);
    for q in [
        "WITH $p AS x MATCH (x)-->(y) RETURN y.name",
        "WITH $p AS x RETURN exists((x)-->())",
        "WITH $p AS x RETURN COUNT { (x)-->() }",
        "WITH $p AS x RETURN [(x)-->(y) | y.name]",
    ] {
        let e = with(Some(&secret), q).err().unwrap_or_else(|| panic!("`{q}` walked out of a hidden node"));
        assert!(e.contains("an entity passed as a parameter"), "{q}: {e}");
    }
    // The control: without a scope, the same value walks out of the vault.
    assert_eq!(with(None, "WITH $p AS x MATCH (x)-->(y) RETURN y.name"), Ok(vec![vec![Value::Str("bob".into())]]));
}

#[test]
fn a_denied_property_is_absent_in_whatever_the_statement_returns() {
    let g = graph();
    let s = scope(&[], None, &[], &["salary"]);
    let s = Some(&s);
    let rows = ok(
        &g,
        s,
        "MATCH (n:Person {name: 'ann'}) \
         RETURN n, n.salary, properties(n), keys(n), n {.salary, .name}, n {.*}, n['salary'], \
                [(n)-[:KNOWS]->(k) | k], CASE WHEN n.salary > 5 THEN 'rich' ELSE 'no' END",
    );
    assert_eq!(rows.len(), 1);
    let r = &rows[0];
    let no_salary = |v: &Value| match v {
        Value::Node { props, .. } => !props.contains_key("salary") && props.contains_key("name"),
        Value::Map(m) => !m.contains_key("salary") || m.get("salary") == Some(&Value::Null),
        Value::List(l) => l.iter().all(|x| matches!(x, Value::Node { props, .. } if !props.contains_key("salary"))),
        _ => false,
    };
    assert!(no_salary(&r[0]), "RETURN n: {:?}", r[0]);
    assert_eq!(r[1], Value::Null, "n.salary");
    assert!(no_salary(&r[2]), "properties(n): {:?}", r[2]);
    assert_eq!(r[3], Value::List(vec![Value::Str("name".into())].into()), "keys(n)");
    assert!(no_salary(&r[4]) && no_salary(&r[5]), "map projections: {:?} {:?}", r[4], r[5]);
    assert_eq!(r[6], Value::Null, "n['salary']");
    assert!(no_salary(&r[7]), "a node inside a list: {:?}", r[7]);
    assert_eq!(r[8], Value::Str("no".into()), "a projection computed from it sees it absent");
    // A path carries its nodes without it too.
    let rows = ok(&g, s, "MATCH p = (:Person {name: 'ann'})-[:KNOWS]->() RETURN nodes(p)");
    assert!(no_salary(&rows[0][0]), "{:?}", rows[0][0]);
    // A filter over the whole node sees the node the session sees, without
    // it; only naming the property is refused.
    assert_eq!(ok(&g, s, "MATCH (n:Person {name: 'ann'}) WHERE 'salary' IN keys(n) RETURN count(n)"), int(0));
    // Every other property is untouched, and without the scope so is salary.
    assert_eq!(ok(&g, s, "MATCH (n {name: 'bob'}) RETURN n.name"), vec![vec![Value::Str("bob".into())]]);
    assert_eq!(ok(&g, None, "MATCH (n {name: 'bob'}) RETURN n.salary"), int(20));
}

#[test]
fn a_denied_property_in_any_other_position_is_refused_by_name_never_silently_nulled() {
    let g = graph();
    let s = scope(&[], None, &[], &["salary"]);
    let s = Some(&s);
    for q in [
        "MATCH (n:Person) WHERE n.salary > 15 RETURN n.name",
        "MATCH (n:Person) RETURN n.name ORDER BY n.salary",
        "MATCH (n:Person) RETURN max(n.salary)",
        "MATCH (n:Person) RETURN count(n.salary)",
        "MATCH (n:Person) WITH n.salary AS s RETURN s",
        "MATCH (n:Person) UNWIND [n.salary] AS s RETURN s",
        "MATCH (n:Person {salary: 10}) RETURN n.name",
        "MATCH (n:Person) WHERE n.salary IS NULL RETURN n.name",
        "MATCH (n:Person) SET n.salary = 1",
        "MATCH (n:Person) REMOVE n.salary",
        "CREATE (:Person {name: 'x', salary: 1})",
        "MATCH (n:Person {name: 'ann'}) SET n = {name: 'ann'}",
        "MATCH (n:Person {name: 'ann'}) SET n += $m",
        "MATCH (n:Person) RETURN n[$k]",
        "MATCH (n:Person) CALL { WITH n RETURN n.salary AS s } RETURN s",
        "MATCH (n:Person) RETURN n {.salary} ORDER BY n.name SKIP 0",
    ] {
        match run(&g, s, q) {
            Err(e) => assert!(e.contains("salary") || e.contains("some properties") || e.contains("every property"), "{q}: {e}"),
            Ok(rows) if q.contains("n {.salary} ORDER") => {
                assert!(rows.iter().all(|r| matches!(&r[0], Value::Map(m) if m.get("salary") == Some(&Value::Null))));
            }
            Ok(rows) => panic!("{q} was answered: {rows:?}"),
        }
    }
    // What the refusals protect: the filter without the scope finds three.
    assert_eq!(ok(&g, None, "MATCH (n:Person) WHERE n.salary > 15 RETURN count(n)"), int(3));
    // And nothing was written.
    assert_eq!(ok(&g, None, "MATCH (n:Person {name: 'ann'}) RETURN n.salary"), int(10));
}

/// Runs morsels on real threads, counting them.
struct Threads(usize, std::sync::atomic::AtomicUsize);

impl ScopedExec for Threads {
    fn width(&self) -> usize {
        self.0
    }
    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        self.1.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
        std::thread::scope(|sc| {
            for w in 0..self.0 {
                sc.spawn(move || {
                    let mut i = w;
                    while i < n {
                        f(i);
                        i += self.0;
                    }
                });
            }
        });
    }
}

/// Whether a denied `salary` came back anywhere in `v`.
fn carries_salary(v: &Value) -> bool {
    match v {
        Value::Node { props, .. } | Value::Rel { props, .. } => props.contains_key("salary"),
        Value::List(l) | Value::Path(l) => l.iter().any(carries_salary),
        Value::Map(m) => m.get("salary").is_some_and(|x| *x != Value::Null) || m.values().any(carries_salary),
        _ => false,
    }
}

#[test]
fn a_node_built_on_a_morsel_worker_is_stripped_like_one_built_on_the_coordinator() {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    ok(
        &g,
        None,
        "UNWIND range(1, 2000) AS i CREATE (:P {id: i, salary: i})-[:R {salary: i, w: 1}]->(:Q {id: i, salary: i})",
    );
    let s = scope(&[], None, &[], &["salary"]);
    // Each of these builds its values on the workers when a morsel
    // executor is installed — the shapes a worker without the statement's
    // scope was found to leak on.
    let shapes = [
        "MATCH (n:P) WITH n RETURN n",
        "MATCH (n:P) RETURN properties(n)",
        "MATCH (n:P) RETURN n {.*}",
        "MATCH (n:P) RETURN collect(n)",
        "MATCH p = (n:P)-[:R]->(m) RETURN p",
        "MATCH (n:P)-[:R*1..2]->(m) RETURN m",
    ];
    let serial: Vec<_> = shapes.iter().map(|q| ok(&g, Some(&s), q)).collect();
    let threads = Arc::new(Threads(4, std::sync::atomic::AtomicUsize::new(0)));
    g.set_exec(Some(Arc::clone(&threads) as Arc<dyn ScopedExec>));
    g.set_parallel_min_rows(2);
    let parallel: Vec<_> = shapes.iter().map(|q| ok(&g, Some(&s), q)).collect();
    g.set_exec(None);
    assert!(threads.1.load(std::sync::atomic::Ordering::Relaxed) > 1, "the stages ran on the workers");
    for ((q, a), b) in shapes.iter().zip(&serial).zip(&parallel) {
        assert!(!a.is_empty(), "{q}");
        assert!(!a.iter().flatten().any(carries_salary), "{q} serially: {:?}", a[0]);
        assert!(!b.iter().flatten().any(carries_salary), "{q} on the workers: {:?}", b[0]);
        let sorted = |r: &Vec<Vec<Value>>| {
            let mut r: Vec<String> = r.iter().map(|x| format!("{x:?}")).collect();
            r.sort();
            r
        };
        assert_eq!(sorted(a), sorted(b), "{q}: the workers answered differently");
    }
    // The control: without the scope, the same shapes carry it.
    assert!(ok(&g, None, shapes[0]).iter().flatten().any(carries_salary));
}

const CORPUS: &[&str] = &[
    "MATCH (n) RETURN count(n)",
    "MATCH (n:Person) RETURN n ORDER BY n.name",
    "MATCH (a {name: 'ann'})-[*1..2]->(b) RETURN b.name ORDER BY b.name",
    "MATCH (n:Person) WHERE n.salary > 15 RETURN n.name, n.salary ORDER BY n.salary",
    "MATCH (a)-[r]->(b) RETURN type(r), count(*) ORDER BY type(r)",
    "MATCH (n) RETURN n {.*} ORDER BY n.name",
    "MATCH p = shortestPath((a {name: 'ann'})-[*]-(b {name: 'bob'})) RETURN length(p)",
    "MATCH (a {name: 'ann'}) RETURN [(a)-->(x) | x.name] AS xs",
    "MERGE (n:Person {name: 'ann'}) RETURN n.salary",
];

#[test]
fn an_unrestricted_scope_changes_nothing_and_a_restricted_one_is_held_to() {
    let plain = graph();
    let scoped = graph();
    let open = Arc::new(AccessScope::unrestricted());
    for q in CORPUS {
        let (a, ta) = engram_observe::with_trace(|| run(&plain, None, q));
        let (b, tb) = engram_observe::with_trace(|| run(&scoped, Some(&open), q));
        assert!(a.is_ok(), "{q}: {a:?}");
        assert_eq!(a, b, "{q}: an unrestricted scope changed the answer");
        assert_eq!(ta.digest(), tb.digest(), "{q}: an unrestricted scope changed the trace");
        for t in [&ta, &tb] {
            assert_eq!(t.counters().get("access.statements held to a scope").copied().unwrap_or(0), 0, "{q}");
        }
    }
    // The other direction: a restricted one is held to, so the zero above is
    // a counter that can move.
    let s = scope(&["Secret"], None, &[], &[]);
    let (_, t) = engram_observe::with_trace(|| run(&plain, Some(&s), "MATCH (n) RETURN count(n)"));
    assert_eq!(t.counters().get("access.statements held to a scope").copied(), Some(1));
}

#[test]
fn a_crash_between_holding_a_statement_and_running_it_leaves_no_scope_behind() {
    let g = graph();
    let s = scope(&[], None, &[], &["salary"]);
    let crashed = engram_observe::with_crash_at(
        "access.between_holding_a_statement_to_its_scope_and_running_it",
        || run(&g, Some(&s), "MATCH (n {name: 'ann'}) RETURN n.salary"),
    );
    assert!(crashed.is_err(), "the crash point fired");
    // The next statement on this thread runs under no scope.
    assert_eq!(ok(&g, None, "MATCH (n {name: 'ann'}) RETURN n.salary"), int(10));
}

/// The same holds in a SHOW listing's tail (the rev 275 review's blocker). A
/// tail runs no pattern, so an entity reaches it only as a parameter, and a
/// tail's parameters are held as any statement's are: `startNode` and
/// `endNode` — the only functions that fetch from the graph by an id a value
/// carries — are refused a forged relationship there too.
#[test]
fn a_show_tail_holds_its_parameters_as_any_statement_does() {
    let g = graph();
    ok(&g, None, "MATCH (n:Person) RETURN count(n)");
    let ddl = engram_cypher::parse_any("CREATE INDEX person_name FOR (n:Person) ON (n.name)").expect("ddl");
    engram_graph::run_stmt(&g, &ddl, std::collections::BTreeMap::new()).expect("index");
    let id_of = |name: &str| match &ok(&g, None, &format!("MATCH (n {{name: '{name}'}}) RETURN id(n)"))[0][0] {
        Value::Int(i) => *i as u64,
        other => panic!("{name}: {other:?}"),
    };
    let (ann, vault) = (id_of("ann"), id_of("vault"));
    let forged = Value::Rel {
        id: 0,
        src: ann,
        dst: vault,
        rel_type: "KNOWS".into(),
        props: std::collections::BTreeMap::new(),
    };
    let with = |s: Option<&Arc<AccessScope>>, q: &str| -> Result<Vec<Vec<Value>>, String> {
        let stmt = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        let params = [("r".to_string(), forged.clone())].into_iter().collect();
        with_access(s.cloned(), || engram_graph::run_stmt(&g, &stmt, params))
            .map(|r| r.rows)
            .map_err(|e| e.to_string())
    };
    let secret = scope(&["Secret"], None, &[], &[]);
    for q in [
        "SHOW INDEXES YIELD name LIMIT 1 RETURN endNode($r).name AS x",
        "SHOW INDEXES YIELD name LIMIT 1 RETURN startNode($r).name AS x",
        "SHOW INDEXES YIELD name WHERE endNode($r) IS NOT NULL RETURN name",
        "SHOW INDEXES YIELD name LIMIT 1 UNWIND [$r] AS r RETURN endNode(r).name AS x",
    ] {
        let e = with(Some(&secret), q).err().unwrap_or_else(|| panic!("{q} was answered"));
        assert!(e.contains("an entity passed as a parameter"), "{q}: {e}");
    }
    // The control: with no scope the same value reaches the node.
    assert_eq!(
        with(None, "SHOW INDEXES YIELD name LIMIT 1 RETURN endNode($r).name AS x"),
        Ok(vec![vec![Value::Str("vault".into())]])
    );
}

/// A list an expression builds is held to the statement's row budget, on every
/// evaluator (asked by the review of the SHOW-tail fix, and by the review of
/// that fix). `range()` builds its whole list at once, and a comprehension, a
/// concatenation or a reduce builds lists inside lists, so one read session's
/// `UNWIND range(1, 2000000000)` or `[i IN range(1, K) | range(1, K)]` could
/// take the server's memory — at the top level, after a MATCH on the columnar
/// path (which evaluates with no graph hooks), and in a SHOW listing's tail
/// alike. Every list one evaluation builds is charged to one allowance —
/// here set directly (`[limits] list_values`), as a row budget alone never
/// takes it under `LIST_VALUES_FLOOR` — and `range()` before it builds
/// anything, only once its arguments are ones it would build from.
#[test]
fn a_list_longer_than_the_row_budget_is_refused_before_it_is_built() {
    let g = graph();
    let ddl = engram_cypher::parse_any("CREATE INDEX person_name FOR (n:Person) ON (n.name)").expect("ddl");
    engram_graph::run_stmt(&g, &ddl, std::collections::BTreeMap::new()).expect("index");
    g.set_row_budget(Some(10_000));
    g.set_list_values(Some(10_000));
    let run = |q: &str| {
        let stmt = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        engram_graph::run_stmt(&g, &stmt, std::collections::BTreeMap::new())
            .map(|r| r.rows)
            .map_err(|e| e.to_string())
    };
    // A million is a hundred times the budget and about 80 MB should a guard
    // be missing, so a failure here is an assertion, not the build pod's
    // memory.
    let refused = [
        "UNWIND range(1, 1000000) AS i RETURN count(i)",
        "RETURN size(range(1, 1000000)) AS n",
        "UNWIND range(1000000, 1, -1) AS i RETURN count(i)",
        "WITH 1 AS one RETURN size(range(one, 1000000)) AS n",
        "MATCH (n:Person) UNWIND range(1, 1000000) AS i RETURN count(i)",
        "MATCH (n:Person) WITH range(1, 1000000) AS l RETURN count(*)",
        "MATCH (n:Person) RETURN size(range(1, 1000000)) AS n",
        "RETURN size([i IN range(1, 5000) | range(1, 5000)]) AS n",
        "MATCH (n:Person) RETURN size([i IN range(1, 5000) | range(1, 5000)]) AS n",
        "RETURN size(reduce(acc = [], i IN range(1, 5000) | acc + range(1, 5))) AS n",
        // A shared list concatenated is copied, and the copy is charged whole.
        "WITH range(1, 5000) AS a RETURN size([i IN range(1, 3) | a + [i]]) AS n",
        "SHOW INDEXES YIELD name LIMIT 1 UNWIND range(1, 1000000) AS i RETURN count(i)",
        "SHOW INDEXES YIELD name LIMIT 1 RETURN size([i IN range(1, 5000) | range(1, 5000)]) AS n",
    ];
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        for q in refused {
            let e = run(q).err().unwrap_or_else(|| panic!("{q} (columnar {columnar}) was answered"));
            assert!(
                e.contains("would build more values"),
                "{q} (columnar {columnar}): refused, but not by the list rule: {e}"
            );
            assert!(
                !e.split(|c: char| !c.is_ascii_digit()).any(|n| n == "10000"),
                "{q}: the refusal names the budget: {e}"
            );
        }
        // Within the budget it answers, after a MATCH too, and nested lists
        // within it are built.
        assert_eq!(run("UNWIND range(1, 5000) AS i RETURN count(i)"), Ok(vec![vec![Value::Int(5000)]]));
        assert_eq!(
            run("MATCH (n:Person) WITH n LIMIT 1 UNWIND range(1, 5000) AS i RETURN count(i)"),
            Ok(vec![vec![Value::Int(5000)]])
        );
        assert_eq!(run("RETURN size([i IN range(1, 50) | range(1, 50)]) AS n"), Ok(vec![vec![Value::Int(50)]]));
    }
    g.set_columnar_scans(true);
    // Charged per evaluation, not per statement: a short list built on every
    // row costs a long run nothing.
    assert_eq!(
        run("UNWIND range(1, 9000) AS i WITH i WHERE size([j IN range(1, 3) | j * i]) = 3 RETURN count(i)"),
        Ok(vec![vec![Value::Int(9000)]])
    );
    assert_eq!(run("RETURN size(range(5, 1)) AS n"), Ok(vec![vec![Value::Int(0)]]));
    assert_eq!(
        run("SHOW INDEXES YIELD name LIMIT 1 UNWIND range(1, 3) AS i RETURN count(i)"),
        Ok(vec![vec![Value::Int(3)]])
    );
    // A malformed call is refused for what is wrong with it, before its size
    // is judged, as range() itself says it.
    let e = run("RETURN size(range(1, 1000000, 0)) AS n").expect_err("a zero step");
    assert!(e.contains("step must not be zero"), "{e}");
    for step in ["'x'", "true"] {
        let e = run(&format!("RETURN size(range(1, 1000000, {step})) AS n")).expect_err("a step not a number");
        assert!(e.contains("step must be an integer"), "{step}: {e}");
    }
    // A Float step, as a driver sends a JavaScript number, is truncated as Neo4j's run time truncates it (ledger
    // L-2365), and the list it truncates to is judged before it is built: 1.5 is a step of 1, a million values, and
    // 0.5 is a zero step.
    let with_step = |step: f64| {
        let stmt = engram_cypher::parse_any("RETURN size(range(1, 1000000, $step)) AS n").expect("parse");
        engram_graph::run_stmt(&g, &stmt, [("step".to_string(), Value::Float(step))].into_iter().collect())
            .map(|r| r.rows)
            .map_err(|e| e.to_string())
    };
    let e = with_step(1.5).expect_err("a million values");
    assert!(e.contains("would build more values"), "a step of 1.5: {e}");
    let e = with_step(0.5).expect_err("a zero step");
    assert!(e.contains("step must not be zero"), "a step of 0.5: {e}");
    assert_eq!(with_step(250_000.9), Ok(vec![vec![Value::Int(4)]]), "a step of 250000.9 builds four values");
    // A list from elsewhere — a parameter, which the statement did not build —
    // is held by the rows it makes: UNWIND refuses one that would take the
    // statement past its rows before copying it into them. `RETURN *` keeps
    // the statement on the materialising path, where that check is.
    let unwind = |n: i64| {
        let stmt = engram_cypher::parse_any("UNWIND $xs AS i RETURN *").expect("parse");
        let xs = Value::List((0..n).map(Value::Int).collect::<Vec<_>>().into());
        engram_observe::with_trace(|| {
            engram_graph::run_stmt(&g, &stmt, [("xs".to_string(), xs)].into_iter().collect())
                .map(|r| r.rows.len())
                .map_err(|e| e.to_string())
        })
    };
    let (r, t) = unwind(12_000);
    let e = r.err().unwrap_or_else(|| panic!("a list past the budget was unwound"));
    assert!(e.contains("row budget"), "{e}");
    assert_eq!(
        t.counters().get("interp.an UNWIND list refused before it was copied into rows").copied(),
        Some(1),
        "refused by UNWIND before the copy, not by the rows after it"
    );
    assert_eq!(unwind(9_000).0, Ok(9_000));
    // A comprehension builds what it keeps: over a parameter the statement
    // did not build, its output is charged, and its filter's input is not.
    let xs = Value::List((0..12_000).map(Value::Int).collect::<Vec<_>>().into());
    let with_xs = |q: &str| {
        let stmt = engram_cypher::parse_any(q).expect("parse");
        engram_graph::run_stmt(&g, &stmt, [("xs".to_string(), xs.clone())].into_iter().collect())
            .map(|r| r.rows)
            .map_err(|e| e.to_string())
    };
    let e = with_xs("RETURN size([x IN $xs | x * 2]) AS n").expect_err("a comprehension past the budget");
    assert!(e.contains("would build more values"), "{e}");
    assert_eq!(with_xs("RETURN size([x IN $xs WHERE x < 3 | x]) AS n"), Ok(vec![vec![Value::Int(3)]]));
}

/// The list allowance rides to the statement's morsel workers: a list built
/// on a worker is held to the budget as one built on the statement's thread
/// (the review of rev 276 — the columnar stage evaluates with no graph hooks).
#[test]
#[allow(clippy::disallowed_methods)]
fn a_list_built_on_a_morsel_worker_is_held_to_the_budget() {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    ok(&g, None, "UNWIND range(1, 200) AS i CREATE (:P {id: i})-[:R]->(:Q {id: i})");
    g.set_row_budget(Some(10_000));
    g.set_list_values(Some(10_000));
    let threads = Arc::new(Threads(4, std::sync::atomic::AtomicUsize::new(0)));
    g.set_exec(Some(Arc::clone(&threads) as Arc<dyn ScopedExec>));
    g.set_parallel_min_rows(2);
    let run = |q: &str| {
        let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        run_query(&g, &stmt, std::collections::BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
    };
    // A materialised projection's pattern comprehensions and subqueries are
    // evaluated on the workers, a row each (`heavy_items_in_parallel`).
    let answered = run("MATCH (n:P) RETURN n.id AS id, [(n)-[:R]->(q) | q.id] AS s ORDER BY id");
    assert_eq!(answered.map(|r| r.len()), Ok(200));
    assert!(threads.1.load(std::sync::atomic::Ordering::Relaxed) > 1, "the projection ran on the workers");
    // The columnar stage folds a label's rows on the workers, evaluating its
    // UNWIND lists and WITH items with no graph hooks at all.
    let (r, t) = engram_observe::with_trace(|| run("MATCH (n:P) UNWIND range(n.id, n.id + 2) AS i RETURN count(i) AS c"));
    assert_eq!(r, Ok(vec![vec![Value::Int(600)]]));
    assert!(
        t.counters().get("interp.columnar stage folded its survivors on the workers").copied().unwrap_or(0) > 0,
        "the stage folded on the workers: {:?}",
        t.counters()
    );
    // Each list reads its row: one that reads none is evaluated once, on the
    // statement's thread.
    for q in [
        "MATCH (n:P) UNWIND range(n.id, n.id + 20000) AS i RETURN count(i) AS c",
        "MATCH (n:P) WITH n, range(n.id, n.id + 20000) AS l RETURN count(l) AS c",
        "MATCH (n:P) RETURN n.id AS id, [(n)-[:R]->(q) | size(range(q.id, q.id + 20000))] AS s ORDER BY id",
        "MATCH (n:P) RETURN n.id AS id, COUNT { MATCH (n)-[:R]->(q) WHERE size(range(q.id, q.id + 20000)) > 0 } AS c ORDER BY id",
        "MATCH (n:P) WHERE size([i IN range(n.id, n.id + 199) | range(n.id, n.id + 199)]) > 0 RETURN count(n) AS c",
        "MATCH (n:P) RETURN sum(size([i IN range(n.id, n.id + 199) | range(n.id, n.id + 199)])) AS s",
    ] {
        let e = run(q).expect_err("a list past the budget was built on a worker");
        assert!(e.contains("would build more values"), "{q}: {e}");
    }
    g.set_exec(None);
}

/// What an evaluation HOLDS is bounded, not everything it built (the review of
/// #28): summed, the small list each match or element builds and drops passed
/// the floor on a hub's per-match scoring though only one existed at a time.
/// What it keeps — a list of lists, a growing accumulator, a doubling string —
/// is held, and refused past the allowance.
#[test]
fn a_list_built_and_dropped_is_not_held_against_the_next() {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    ok(&g, None, "CREATE (h:Hub) WITH h UNWIND range(1, 2000) AS i CREATE (h)-[:R]->(:Q {i: i})");
    g.set_list_values(Some(10_000));
    let run = |q: &str| {
        let stmt = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        run_query(&g, &stmt, std::collections::BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
    };
    // Each builds 2,000 x 11 = 22,000 values and holds at most a few thousand.
    for (q, n) in [
        ("MATCH (h:Hub) RETURN size([(h)-[:R]->(q) | size(range(1, 11))]) AS n", 2000),
        ("RETURN size([i IN range(1, 2000) | size(range(1, 11))]) AS n", 2000),
        ("RETURN reduce(s = 0, i IN range(1, 2000) | s + size(range(1, 11))) AS n", 22_000),
        ("RETURN size([i IN range(1, 2000) WHERE size(range(1, 11)) = 11]) AS n", 2000),
    ] {
        assert_eq!(run(q), Ok(vec![vec![Value::Int(n)]]), "{q}");
    }
    // What is kept is held, and refused past the allowance.
    for q in [
        "MATCH (h:Hub) RETURN size([(h)-[:R]->(q) | range(1, 11)]) AS n",
        "RETURN size([i IN range(1, 2000) | range(1, 11)]) AS n",
        "RETURN size([i IN range(1, 2000) | [range(1, 11)]]) AS n",
        "RETURN size(reduce(acc = [], i IN range(1, 2000) | acc + range(1, 11))) AS n",
        // Strings, at one value per 64 bytes: a doubling string, and a
        // function that doubles one.
        "RETURN size(reduce(s = 'x', i IN range(1, 26) | s + s)) AS n",
        "RETURN size(reduce(s = 'a', i IN range(1, 26) | replace(s, 'a', 'aa'))) AS n",
    ] {
        let e = run(q).expect_err("what an evaluation holds past the allowance");
        assert!(e.contains("would build more values"), "{q}: {e}");
    }
    // A long string that is not grown is held like any other value.
    assert_eq!(run("RETURN size(reduce(s = '', i IN range(1, 1000) | s + 'abcdefgh')) AS n"), Ok(vec![vec![Value::Int(8000)]]));
}

/// A row budget never takes the list allowance under a floor no ordinary list
/// reaches (the review of #28): a budget set small to bound rows must not stop
/// an embedding or a token list being built. An operator's explicit allowance
/// (`[limits] list_values`) may go under it, and `0` is no bound.
#[test]
fn a_small_row_budget_does_not_stop_an_ordinary_list() {
    let g = graph();
    g.set_row_budget(Some(100));
    let run = |q: &str| {
        let stmt = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        engram_graph::run_stmt(&g, &stmt, std::collections::BTreeMap::new())
            .map(|r| r.rows)
            .map_err(|e| e.to_string())
    };
    let embedding = format!("[{}]", (0..1536).map(|i| format!("{i}.5")).collect::<Vec<_>>().join(", "));
    let sized = format!("RETURN size({embedding}) AS n");
    assert_eq!(run(&sized), Ok(vec![vec![Value::Int(1536)]]), "a 1,536-value embedding under a 100-row budget");
    assert_eq!(run("RETURN size([i IN range(1, 5000) | i]) AS n"), Ok(vec![vec![Value::Int(5000)]]));
    let past = format!("RETURN size(range(1, {})) AS n", engram_graph::LIST_VALUES_FLOOR + 1);
    let e = run(&past).expect_err("a list past the floor");
    assert!(e.contains("would build more values"), "{e}");
    // An operator's allowance goes under the floor.
    g.set_list_values(Some(1_000));
    let e = run(&sized).expect_err("past the explicit allowance");
    assert!(e.contains("would build more values"), "{e}");
    // `0` is no bound at all.
    g.set_list_values(Some(0));
    assert_eq!(run(&sized), Ok(vec![vec![Value::Int(1536)]]));
}

/// A statement run at a point (`engram.snapshot.run`) is held to the scope as
/// any statement is (the rev 275 review). Its parameters are held at any
/// nesting — a forged relationship among them is refused by name — and under a
/// scope that hides rows it returns no node or relationship: one bound at the
/// point was judged visible there, and the statement here would traverse from
/// it without judging it again — here, from a node hidden since.
#[test]
fn a_statement_run_at_a_point_holds_its_parameters_and_returns_no_entity_to_a_scope() {
    let g = graph();
    let id_of = |name: &str| match &ok(&g, None, &format!("MATCH (n {{name: '{name}'}}) RETURN id(n)"))[0][0] {
        Value::Int(i) => *i as u64,
        other => panic!("{name}: {other:?}"),
    };
    let (ann, vault) = (id_of("ann"), id_of("vault"));
    let point = g.commit_point();
    ok(&g, None, "MATCH (b:Person {name: 'bob'}) SET b:Secret");
    let secret = scope(&["Secret"], None, &[], &[]);
    let with = |s: Option<&Arc<AccessScope>>, q: &str, params: Vec<(&str, Value)>| -> Result<Vec<Vec<Value>>, String> {
        let parsed = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
        let params = params.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        with_access(s.cloned(), || run_query(&g, &parsed, params)).map(|r| r.rows).map_err(|e| e.to_string())
    };
    let forged = Value::Rel { id: 0, src: ann, dst: vault, rel_type: "KNOWS".into(), props: Default::default() };
    let inner = format!(
        "CALL engram.snapshot.run('eg:{point}', 'RETURN endNode($r).name AS x', {{r: $r}}) YIELD value RETURN value.x"
    );
    let e = with(Some(&secret), &inner, vec![("r", forged)]).expect_err("a forged relationship was taken");
    assert!(e.contains("an entity passed as a parameter"), "{e}");
    // An entity this statement bound, handed into the view: the view would
    // walk it as the point held it, judged by the labels it carries here. The
    // statement's own hold never sees it — it is no parameter of the caller's.
    let handed = format!(
        "MATCH (a:Person {{name: 'ann'}}) CALL engram.snapshot.run('eg:{point}', \
         'WITH $a AS a MATCH (a)-[:KNOWS]->(m) RETURN m.name AS x', {{a: a}}) YIELD value RETURN value.x"
    );
    let e = with(Some(&secret), &handed, vec![]).expect_err("an entity was handed into the view");
    assert!(e.contains("an entity passed as a parameter"), "{e}");

    let bob_then = format!(
        "CALL engram.snapshot.run('eg:{point}', \"MATCH (p:Person {{name: 'bob'}}) RETURN p\") YIELD value \
         WITH value.p AS p MATCH (p)-[:WORKS_AT]->(c) RETURN c.name"
    );
    let e = with(Some(&secret), &bob_then, vec![]).expect_err("an entity from the point crossed back");
    assert!(e.contains("returns no node or relationship"), "{e}");
    // Its properties cross, and match again here, where bob is hidden now.
    let by_name = format!(
        "CALL engram.snapshot.run('eg:{point}', \"MATCH (p:Person {{name: 'bob'}}) RETURN p.name AS name\") \
         YIELD value MATCH (p:Person {{name: value.name}})-[:WORKS_AT]->(c) RETURN c.name"
    );
    assert_eq!(with(Some(&secret), &by_name, vec![]), Ok(Vec::new()), "bob is hidden now, and matches nothing");
    // The control: with no scope, the point's entity is returned and traversed.
    assert_eq!(with(None, &bob_then, vec![]), Ok(vec![vec![Value::Str("acme".into())]]));
}

/// A session's scope names every label it was granted, and the rewrite joins
/// a condition per label into the pattern: a few hundred `READ` grants built
/// a chain the evaluator recursed a level per label into, and a principal
/// holding 500 overflowed the engine worker's stack — which is not a panic a
/// session boundary catches but an abort of the whole process, every tenant
/// with it. Run on a thread with the engine worker's stack, thousands of
/// visible and hidden labels are read through without exhausting it.
#[test]
fn a_session_granted_thousands_of_labels_reads_without_exhausting_its_stack() {
    let answer = std::thread::Builder::new()
        .stack_size(engram_cypher::MIN_PARSER_STACK_BYTES)
        .spawn(|| {
            let g = graph();
            let only: Vec<String> = (0..1_000).map(|i| format!("Granted{i}")).chain(["Person".to_string()]).collect();
            let hidden: Vec<String> = (0..1_000).map(|i| format!("Hidden{i}")).chain(["Secret".to_string()]).collect();
            let s = Arc::new(AccessScope {
                labels: Visibility { only: Some(only.into_iter().collect()), hidden: hidden.into_iter().collect() },
                types: Visibility { only: None, hidden: BTreeSet::new() },
                denied_props: BTreeSet::new(),
            });
            let s = Some(&s);
            (
                ok(&g, s, "MATCH (n) RETURN count(n)"),
                ok(&g, s, "MATCH (a)-[:KNOWS]->(b) RETURN count(*)"),
            )
        })
        .expect("spawn")
        .join()
        .expect("the reads finished");
    // ann, bob and cy: spy is a secret, vault and acme are not people.
    assert_eq!(answer.0, int(3));
    assert_eq!(answer.1, int(0), "ann knows only spy, and spy is hidden");
}
