//! A property a `NOT NULL` or a key constraint requires is asked for at the commit, of the state
//! the transaction leaves, by whatever road the transaction wrote; uniqueness is asked at each
//! write. A write with no transaction around it is held at once.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, GraphTxn, RunError, run_stmt, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::{KeyView, Store, with_key_view};

type Rows = Vec<Vec<Value>>;
type Props = BTreeMap<String, Value>;

fn asked(g: &Graph, q: &str) -> Result<Rows, RunError> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows)
}

/// `qs` in one explicit transaction, each of which answers: the transaction, not yet committed.
fn inside(g: &Graph, qs: &[&str]) -> GraphTxn {
    let mut txn = g.open_txn();
    for q in qs {
        let (back, r) = g.with_txn(txn, || asked(g, q));
        r.unwrap_or_else(|e| panic!("a statement was refused before its commit: `{q}`: {e}"));
        txn = back;
    }
    txn
}

/// `q` on its own, as a session runs it: its rows once its commit has stood.
fn alone(g: &Graph, q: &str) -> Result<Rows, GraphError> {
    let (txn, r) = g.with_autocommit_txn(g.open_txn(), || asked(g, q));
    match r {
        Ok(rows) => g.commit_owned(txn).map(|()| rows),
        Err(RunError::Graph(e)) => {
            g.rollback_owned(txn);
            Err(e)
        }
        Err(e) => panic!("`{q}`: {e}"),
    }
}

fn count(g: &Graph, q: &str) -> i64 {
    match asked(g, q).unwrap_or_else(|e| panic!("`{q}`: {e}")).as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(n)] => *n,
            other => panic!("`{q}`: {other:?}"),
        },
        other => panic!("`{q}`: {other:?}"),
    }
}

fn broke_it<T>(r: &Result<T, GraphError>) -> bool {
    matches!(r, Err(GraphError::ConstraintViolation(_)))
}

/// `Person.name` and `KNOWS.since` required, `(Box.shelf, Box.place)` a node key and `KEPT.deed` a
/// relationship key.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "CREATE CONSTRAINT person_name FOR (n:Person) REQUIRE n.name IS NOT NULL",
        "CREATE CONSTRAINT box_key FOR (n:Box) REQUIRE (n.shelf, n.place) IS NODE KEY",
        "CREATE CONSTRAINT knows_since FOR ()-[r:KNOWS]-() REQUIRE r.since IS NOT NULL",
        "CREATE CONSTRAINT owns_deed FOR ()-[r:KEPT]-() REQUIRE r.deed IS RELATIONSHIP KEY",
    ] {
        asked(&g, q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    }
    g
}

/// One statement that breaks a rule and mends it, and one that leaves it broken.
#[test]
fn a_statement_may_give_a_required_property_after_it_made_what_needs_it() {
    let mended = [
        "CREATE (n:Person) SET n.name = 'Ada'",
        "MERGE (n:Person {k: 1}) ON CREATE SET n.name = 'Ada'",
        "CREATE (n {k: 2}) SET n:Person SET n.name = 'Ada'",
        "CREATE (n:Person {name: 'Ada'}) REMOVE n.name SET n.name = 'Bea'",
        "CREATE (n:Person {name: 'Ada'}) SET n = {k: 3} SET n += {name: 'Bea'}",
        "CREATE (n:Person) REMOVE n:Person",
        "CREATE (n:Person) DELETE n",
        "CREATE (n:Box) SET n.shelf = 1 SET n.place = 1",
        "CREATE (a)-[r:KNOWS]->(b) SET r.since = 1",
        "CREATE (a)-[r:KEPT]->(b) SET r.deed = 1",
        "CREATE (a)-[r:KNOWS]->(b) DELETE r",
    ];
    for q in mended {
        let g = graph();
        assert!(alone(&g, q).is_ok(), "a rule its statement keeps in the end refused it: `{q}`");
        assert_eq!(g.verify_constraint_markers().expect("the markers' check"), Vec::<String>::new(), "`{q}`");
    }
    let broken = [
        "CREATE (n:Person {k: 1})",
        "MERGE (n:Person {k: 1})",
        "CREATE (n {k: 1}) SET n:Person",
        "CREATE (n:Person {name: 'Ada'}) REMOVE n.name",
        "CREATE (n:Person {name: 'Ada'}) SET n = {k: 3}",
        "CREATE (n:Person {name: 'Ada'}) SET n.name = null",
        "CREATE (n:Box {shelf: 1})",
        "CREATE (a)-[r:KNOWS]->(b)",
        "CREATE (a)-[r:KEPT {since: 1}]->(b)",
    ];
    for q in broken {
        let g = graph();
        let r = alone(&g, q);
        assert!(broke_it(&r), "a statement that leaves a required property missing stood: `{q}`: {r:?}");
        assert_eq!(count(&g, "MATCH (n) RETURN count(n)"), 0, "a refused statement left something: `{q}`");
    }
}

/// A tuple a transaction completes is unique from the write that completes it, and one it empties
/// is free.
#[test]
fn a_keys_uniqueness_is_asked_at_the_write_that_completes_it() {
    let g = graph();
    alone(&g, "CREATE (:Box {shelf: 1, place: 1})").expect("the first");
    let txn = inside(&g, &["CREATE (:Box {k: 2})", "MATCH (n:Box {k: 2}) SET n.shelf = 1"]);
    let (txn, r) = g.with_txn(txn, || asked(&g, "MATCH (n:Box {k: 2}) SET n.place = 1"));
    assert!(
        matches!(&r, Err(RunError::Graph(GraphError::ConstraintViolation(why))) if why.contains("already exists")),
        "a tuple another node holds was completed: {r:?}"
    );
    g.rollback_owned(txn);
    let txn = inside(
        &g,
        &[
            "MATCH (n:Box {shelf: 1}) REMOVE n.place SET n.k = 1",
            "CREATE (:Box {shelf: 1, place: 1, k: 2})",
            "MATCH (n:Box {k: 1}) SET n.place = 2",
        ],
    );
    g.commit_owned(txn).expect("the tuple was given up before it was taken");
    assert_eq!(count(&g, "MATCH (n:Box {shelf: 1, place: 1, k: 2}) RETURN count(n)"), 1);
    assert_eq!(g.verify_constraint_markers().expect("the markers' check"), Vec::<String>::new());
}

/// A batch of `CALL { } IN TRANSACTIONS` owes its own commit, and answers for no other.
#[test]
fn a_batch_is_asked_at_its_own_commit() {
    let batches = |mode: &str| {
        format!(
            "UNWIND range(1, 4) AS i CALL {{ WITH i CREATE (n:Person {{k: i}}) \
             FOREACH (x IN CASE WHEN i = 3 THEN [] ELSE [1] END | SET n.name = 'Ada') RETURN n.k AS k }} \
             IN TRANSACTIONS OF 1 ROW {mode} RETURN i, k ORDER BY i"
        )
    };
    let g = graph();
    let rows = alone(&g, &batches("ON ERROR CONTINUE")).expect("the statement goes on");
    let went: Vec<bool> = rows.iter().map(|r| r[1] != Value::Null).collect();
    assert_eq!(went, [true, true, false, true], "a batch that leaves a required property missing is the one undone: {rows:?}");
    assert_eq!(count(&g, "MATCH (n:Person) RETURN count(n)"), 3);
    let g = graph();
    let r = alone(&g, &batches(""));
    assert!(broke_it(&r), "a batch that leaves a required property missing did not end its statement: {r:?}");
    assert_eq!(count(&g, "MATCH (n:Person) RETURN count(n)"), 2, "the batches before it stand, and no other");
}

/// With no transaction there is no commit to wait for, bulk loading among it. A write the engine
/// makes a transaction of its own is held when it ends.
#[test]
fn a_write_with_no_transaction_around_it_is_refused_at_once() {
    let person = [String::from("Person")];
    let named: Props = BTreeMap::from([("name".to_string(), Value::Str("Ada".into()))]);
    for bulk in [false, true] {
        let g = graph();
        g.set_bulk_ingest(bulk).expect("bulk");
        let r = g.create_node(&person, &BTreeMap::new());
        assert!(broke_it(&r), "a node without its required property was made, bulk {bulk}: {r:?}");
        let a = g.create_node(&person, &named).expect("one with it");
        let r = g.set_prop(true, a, "name", &Value::Null);
        assert!(broke_it(&r), "a required property was taken away, bulk {bulk}: {r:?}");
        let plain = g.create_node(&[], &BTreeMap::new()).expect("a plain one");
        let r = g.add_labels(plain, &person);
        assert!(broke_it(&r), "a label was given to a node without its property, bulk {bulk}: {r:?}");
        let r = g.create_rel(a, "KNOWS", plain, &BTreeMap::new());
        assert!(broke_it(&r), "a relationship without its required property was made, bulk {bulk}: {r:?}");
        g.set_bulk_ingest(false).expect("bulk off");
        assert_eq!(count(&g, "MATCH (n:Person) WHERE n.name IS NOT NULL RETURN count(n)"), 1, "bulk {bulk}");
        assert_eq!(count(&g, "MATCH (n:Person) RETURN count(n)"), 1, "bulk {bulk}");
    }
}

/// A declaration meets its misfits while it builds, by its own words.
#[test]
fn a_constraint_is_still_refused_over_data_that_breaks_it() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    asked(&g, "CREATE (:Person {k: 1})").expect("a person with no name");
    let e = asked(&g, "CREATE CONSTRAINT person_name FOR (n:Person) REQUIRE n.name IS NOT NULL")
        .expect_err("the declaration")
        .to_string();
    assert!(
        e.contains("an existing node lacks `name` required by `person_name`"),
        "a build's misfit was put off to its batch's commit: {e}"
    );
    assert_eq!(asked(&g, "SHOW CONSTRAINTS").expect("the list").len(), 0);
    asked(&g, "MATCH (n:Person) SET n.name = 'Ada'").expect("a name");
    asked(&g, "CREATE CONSTRAINT person_name FOR (n:Person) REQUIRE n.name IS NOT NULL").expect("THE CONTROL: over data that keeps it");
}

/// A commit under a key view that does not admit the graph's rows reads what it owes as deleted:
/// it is refused for that, whether or not the rule is kept.
#[test]
fn a_commit_that_cannot_read_what_it_owes_is_refused() {
    for (q, kept) in [("CREATE (n:Person {k: 1})", false), ("CREATE (n:Person {k: 1}) SET n.name = 'Ada'", true)] {
        let g = graph();
        let txn = inside(&g, &[q]);
        let theirs = KeyView::statement((Realm(9), Namespace(9)), &[]);
        let r = with_key_view(theirs, || g.commit_owned(txn));
        assert!(
            matches!(&r, Err(GraphError::Store(e)) if format!("{e:?}").contains("OutsideView")),
            "a commit that could not read what it owed was not refused for it (the rule kept: {kept}): {r:?}"
        );
        assert_eq!(count(&g, "MATCH (n:Person) RETURN count(n)"), 0, "it published something");
        if kept {
            g.commit_owned(inside(&g, &[q])).expect("THE CONTROL: under its own keys");
        }
    }
}

/// The look at the commit hears a stop, and nothing is published behind one.
#[test]
fn the_look_at_the_commit_hears_a_stop() {
    let g = graph();
    let q = "UNWIND range(1, 3000) AS k CREATE (n:Person {k: k}) SET n.name = 'Ada'";
    let txn = inside(&g, &[q]);
    let r = with_cancel(Some(Arc::new(AtomicBool::new(true))), || g.commit_owned(txn));
    assert!(matches!(r, Err(GraphError::Cancelled)), "a stopped look went on to its commit: {r:?}");
    assert_eq!(count(&g, "MATCH (n:Person) RETURN count(n)"), 0);
    g.commit_owned(inside(&g, &[q])).expect("with no stop asked");
    assert_eq!(count(&g, "MATCH (n:Person) RETURN count(n)"), 3000);
}

/// What a transaction owes is counted with what it holds: more for each node noted, against the
/// same nodes under a rule of another label.
#[test]
fn what_a_transaction_owes_is_counted_with_what_it_holds() {
    let held = |rule: &str| {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        asked(&g, &format!("CREATE CONSTRAINT c FOR (n:{rule}) REQUIRE n.name IS NOT NULL")).expect("the rule");
        let txn = inside(&g, &["UNWIND range(1, 1000) AS k CREATE (:Person {k: k})"]);
        let held = txn.held_bytes();
        g.rollback_owned(txn);
        held
    };
    let (noted, not) = (held("Person"), held("Cactus"));
    assert!(noted >= not + 16_000, "a thousand noted nodes are not counted: {noted} beside {not}");
}

// ─── Random transactions against a model that judges the end alone ─────────

/// A stream of numbers from a seed.
struct Draw(u64);

impl Draw {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Model {
    nodes: BTreeMap<u64, (BTreeSet<String>, Props)>,
    /// Start, type, end and properties.
    rels: BTreeMap<u64, (u64, String, u64, Props)>,
}

const LABELS: [&str; 3] = ["Person", "Box", "Plain"];
const TYPES: [&str; 3] = ["KNOWS", "KEPT", "PLAIN"];
const NODE_KEYS: [&str; 4] = ["name", "shelf", "place", "other"];
const REL_KEYS: [&str; 3] = ["since", "deed", "other"];

impl Model {
    /// Whether every rule of [`graph`] is kept.
    fn stands(&self) -> bool {
        self.nodes.values().all(|(labels, props)| {
            let has = |k: &str| props.contains_key(k);
            (!labels.contains("Person") || has("name")) && (!labels.contains("Box") || (has("shelf") && has("place")))
        }) && self.rels.values().all(|(_, t, _, props)| match t.as_str() {
            "KNOWS" => props.contains_key("since"),
            "KEPT" => props.contains_key("deed"),
            _ => true,
        })
    }

    fn props_of(&mut self, is_node: bool, id: u64) -> &mut Props {
        if is_node {
            &mut self.nodes.get_mut(&id).expect("a node of the model").1
        } else {
            &mut self.rels.get_mut(&id).expect("a relationship of the model").3
        }
    }

    /// What the graph holds, read back as a model.
    fn read(g: &Graph) -> Model {
        let ids = |q: &str| -> Vec<u64> {
            let rows = asked(g, q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
            rows.iter().map(|r| if let Value::Int(i) = r[0] { i as u64 } else { panic!("{r:?}") }).collect()
        };
        let mut m = Model::default();
        for id in ids("MATCH (n) RETURN id(n)") {
            let Some(Value::Node { labels, props, .. }) = g.node(id).expect("a read") else {
                panic!("node {id} is listed and not there");
            };
            let labels = labels.iter().map(|l| l.to_string()).collect();
            let props = props.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
            m.nodes.insert(id, (labels, props));
        }
        for id in ids("MATCH ()-[r]->() RETURN id(r)") {
            let r = g.rel(id).expect("a read").expect("listed, and there");
            let props = r.props.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
            m.rels.insert(id, (r.src, r.rel_type.to_string(), r.dst, props));
        }
        m
    }
}

/// How a transaction's writes reach the graph.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Road {
    /// Statements.
    Cypher,
    /// The engine's own calls, in a transaction.
    Calls,
    /// The engine's own calls with none, each held when it ends.
    Direct,
}

fn text(props: &Props) -> String {
    let items: Vec<String> = props
        .iter()
        .map(|(k, v)| match v {
            Value::Int(i) => format!("{k}: {i}"),
            Value::Null => format!("{k}: null"),
            other => panic!("{other:?}"),
        })
        .collect();
    format!("{{{}}}", items.join(", "))
}

/// The same in a pattern, where none is written as nothing.
fn in_pattern(props: &Props) -> String {
    if props.is_empty() { String::new() } else { format!(" {}", text(props)) }
}

/// Some properties of `keys`, each a value nothing else has had.
fn some_props(d: &mut Draw, next: &mut i64, keys: &[&str]) -> Props {
    let mut out = Props::new();
    for k in keys {
        if d.below(3) > 0 {
            *next += 1;
            out.insert((*k).to_string(), Value::Int(*next));
        }
    }
    out
}

/// One write of each kind there is, drawn, made on the graph and on the model.
fn write(g: &Graph, m: &mut Model, d: &mut Draw, next: &mut i64, road: Road) -> Result<(), RunError> {
    let cypher = road == Road::Cypher;
    let nodes: Vec<u64> = m.nodes.keys().copied().collect();
    let rels: Vec<u64> = m.rels.keys().copied().collect();
    let made = |q: String| -> Result<u64, RunError> {
        match asked(g, &q)?.as_slice() {
            [row] => match row[0] {
                Value::Int(i) => Ok(i as u64),
                ref other => panic!("`{q}`: {other:?}"),
            },
            other => panic!("`{q}`: {other:?}"),
        }
    };
    let kind = match nodes.len() {
        0 => 0,
        1..=30 => d.below(10),
        _ => 6,
    };
    match kind {
        0 | 1 => {
            let label = LABELS[d.below(3)];
            let props = some_props(d, next, &NODE_KEYS);
            let id = if cypher {
                made(format!("CREATE (n:{label}{}) RETURN id(n)", in_pattern(&props)))?
            } else {
                g.create_node(&[label.to_string()], &props)?
            };
            m.nodes.insert(id, (BTreeSet::from([label.to_string()]), props));
        }
        2 | 3 => {
            let (id, label) = (nodes[d.below(nodes.len())], LABELS[d.below(3)]);
            let add = kind == 2;
            if cypher {
                let verb = if add { "SET" } else { "REMOVE" };
                asked(g, &format!("MATCH (n) WHERE id(n) = {id} {verb} n:{label}"))?;
            } else if add {
                g.add_labels(id, &[label.to_string()])?;
            } else {
                g.remove_labels(id, &[label.to_string()])?;
            }
            let labels = &mut m.nodes.get_mut(&id).expect("a node of the model").0;
            if add {
                labels.insert(label.to_string());
            } else {
                labels.remove(label);
            }
        }
        // A property of a node, or of a relationship, given or taken away.
        4 | 5 | 7 | 8 => {
            let is_node = kind < 7 || rels.is_empty();
            let id = if is_node { nodes[d.below(nodes.len())] } else { rels[d.below(rels.len())] };
            let key = if is_node { NODE_KEYS[d.below(4)] } else { REL_KEYS[d.below(3)] };
            let to = if d.below(2) == 0 {
                Value::Null
            } else {
                *next += 1;
                Value::Int(*next)
            };
            if cypher {
                let of = if is_node { "MATCH (e)" } else { "MATCH ()-[e]->()" };
                let set = text(&Props::from([(key.to_string(), to.clone())]));
                // One at a time, and by a map.
                let item = match (&to, d.below(2)) {
                    (_, 0) => format!("SET e += {set}"),
                    (Value::Int(i), _) => format!("SET e.{key} = {i}"),
                    _ => format!("REMOVE e.{key}"),
                };
                asked(g, &format!("{of} WHERE id(e) = {id} {item}"))?;
            } else {
                g.set_prop(is_node, id, key, &to)?;
            }
            let props = m.props_of(is_node, id);
            if to == Value::Null {
                props.remove(key);
            } else {
                props.insert(key.to_string(), to);
            }
        }
        6 => {
            let id = nodes[d.below(nodes.len())];
            if cypher {
                asked(g, &format!("MATCH (n) WHERE id(n) = {id} DETACH DELETE n"))?;
            } else {
                g.delete_node(id, true)?;
            }
            m.nodes.remove(&id);
            m.rels.retain(|_, (a, _, b, _)| *a != id && *b != id);
        }
        _ => {
            // Every property at once, or a relationship made.
            if d.below(2) == 0 {
                let id = nodes[d.below(nodes.len())];
                let props = some_props(d, next, &NODE_KEYS);
                if cypher {
                    asked(g, &format!("MATCH (n) WHERE id(n) = {id} SET n = {}", text(&props)))?;
                } else {
                    let items: Vec<(&str, Value)> =
                        NODE_KEYS.iter().map(|k| (*k, props.get(*k).cloned().unwrap_or(Value::Null))).collect();
                    g.set_props(true, id, &items)?;
                }
                *m.props_of(true, id) = props;
            } else {
                let (a, b, t) = (nodes[d.below(nodes.len())], nodes[d.below(nodes.len())], TYPES[d.below(3)]);
                let props = some_props(d, next, &REL_KEYS);
                let id = if cypher {
                    made(format!(
                        "MATCH (a) WHERE id(a) = {a} MATCH (b) WHERE id(b) = {b} CREATE (a)-[r:{t}{}]->(b) RETURN id(r)",
                        in_pattern(&props)
                    ))?
                } else {
                    g.create_rel(a, t, b, &props)?
                };
                m.rels.insert(id, (a, t.to_string(), b, props));
            }
        }
    }
    Ok(())
}

/// Some thousands of transactions of one to six writes, by each road: one commits exactly where the
/// model says every rule is kept at its end, one refused leaves nothing, and what is left is the
/// model.
#[test]
fn random_transactions_stand_exactly_where_their_end_keeps_every_rule() {
    for road in [Road::Cypher, Road::Calls, Road::Direct] {
        let g = graph();
        let (mut m, mut d, mut next) = (Model::default(), Draw(0x9E37_79B9_7F4A_7C15), 0i64);
        let (mut stood, mut refused) = (0, 0);
        for round in 0..1_500 {
            let mut after = m.clone();
            let ended: Result<(), GraphError> = if road == Road::Direct {
                // The model takes only what the graph did, so a refused write is judged by a
                // model that took it.
                let mut told = Draw(d.0);
                let mut would = next;
                match write(&g, &mut after, &mut d, &mut next, road) {
                    Ok(()) => Ok(()),
                    Err(RunError::Graph(e)) => {
                        after = m.clone();
                        let twin = inside_twin(&g, &mut after, &mut told, &mut would);
                        g.rollback_owned(twin);
                        Err(e)
                    }
                    Err(e) => panic!("round {round}: {e}"),
                }
            } else {
                let mut txn = g.open_txn();
                for _ in 0..1 + d.below(6) {
                    let (back, r) = g.with_txn(txn, || write(&g, &mut after, &mut d, &mut next, road));
                    assert!(r.is_ok(), "{road:?}, round {round}: a write was refused before its commit: {r:?}");
                    txn = back;
                }
                g.commit_owned(txn)
            };
            match ended {
                Ok(()) => {
                    assert!(after.stands(), "{road:?}, round {round}: a broken rule was let through: {after:?}");
                    m = after;
                    stood += 1;
                }
                Err(GraphError::ConstraintViolation(why)) => {
                    assert!(!after.stands(), "{road:?}, round {round}: a rule kept at the end was refused: {why}: {after:?}");
                    refused += 1;
                }
                Err(e) => panic!("{road:?}, round {round}: {e}"),
            }
            if round % 50 == 0 {
                assert_eq!(Model::read(&g), m, "{road:?}, round {round}: the graph is not the model");
            }
        }
        assert_eq!(Model::read(&g), m, "{road:?}: the graph is not the model");
        assert_eq!(g.verify_constraint_markers().expect("the markers' check"), Vec::<String>::new(), "{road:?}");
        assert!(stood > 150 && refused > 150, "{road:?}: the premise: both ends are met: {stood} stood, {refused} refused");
    }
}

/// The write [`write`] draws next, made in a transaction that is never committed: what the model
/// holds had it stood.
fn inside_twin(g: &Graph, after: &mut Model, d: &mut Draw, next: &mut i64) -> GraphTxn {
    let (txn, r) = g.with_txn(g.open_txn(), || write(g, after, d, next, Road::Calls));
    r.unwrap_or_else(|e| panic!("a write was refused before its commit: {e}"));
    txn
}
