//! A run of `SET x.a = …, x.b = …` on one binding is one write of its
//! entity (ledger L-2228).
//!
//! Each item read its entity's record, decoded it and every property of it
//! twice, and put it back. An application's exposure projection sets nine
//! properties of one relationship a row: nine reads and nine puts of the
//! record for each of the 85,000 relationships it merges, about a minute a
//! statement on a loaded server where Neo4j takes three seconds.
//!
//! One write must leave exactly what the several left, so every case here is
//! held to an oracle: the same properties set by clauses of one item each,
//! which are never a run.
//!
//! A run's values are all evaluated before its one write, as Neo4j's
//! SetProperties evaluates consecutive property items on one variable
//! (ledger L-2315): an item of the run that reads the entity, by any name or
//! through the graph, reads it as it was before the run.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{
    ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, QueryResult, RunError, run_query, run_stmt,
};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const AS_ONE: &str = "graph.props of one entity set as one write";
const ONE_AT_A_TIME: &str = "graph.props a constraint of their entity names were set one at a time";
const LEFT: &str = "graph.a SET left its entity as it was: nothing written";
const GETS: &str = "store.gets";

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).expect("parse"), BTreeMap::new()).expect("ddl");
}

fn try_run(g: &Graph, src: &str) -> Result<QueryResult, RunError> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new())
}

fn run(g: &Graph, src: &str) -> QueryResult {
    try_run(g, src).unwrap_or_else(|e| panic!("run {src}: {e:?}"))
}

fn counted(g: &Graph, src: &str) -> (QueryResult, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")), c)
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// Fifty `(:A {k, org})-[:V {w: 0}]->(:C {id})`.
fn estate() -> Graph {
    let g = graph();
    run(
        &g,
        "UNWIND range(1, 50) AS i CREATE (:A {k: i, org: 'o', old: 'x'})-[:V {w: 0, old: 'x'}]->(:C {id: i})",
    );
    g
}

const EVERY_REL: &str = "MATCH (a:A)-[v:V]->(c:C) RETURN a.k AS k, properties(v) AS v ORDER BY k";
const EVERY_NODE: &str = "MATCH (a:A) RETURN a.k AS k, properties(a) AS a ORDER BY k";

/// The projection's shape: nine properties of one relationship a row, one
/// of them removed. One write a row, a ninth of the reads, and what the
/// nine clauses of one item each leave.
#[test]
fn nine_properties_of_a_relationship_are_one_write_a_row() {
    let items = [
        "v.p1 = a.org",
        "v.p2 = [a.k, c.id]",
        "v.p3 = size([a.k, c.id])",
        "v.p4 = CASE WHEN c.id % 2 = 0 THEN 'even' ELSE 'odd' END",
        "v.p5 = 5.5",
        "v.old = null",
        "v.p7 = 'sbom_projection'",
        "v.p8 = '2026-11-11T00:00:00Z'",
        "v.p9 = a.k",
    ];
    let subject = estate();
    let (r, c) = counted(
        &subject,
        &format!("MATCH (a:A)-[v:V]->(c:C) SET {} RETURN count(*)", items.join(", ")),
    );
    assert_eq!(r.rows, [vec![Value::Int(50)]]);
    assert_eq!(count(&c, AS_ONE), 50, "{c:#?}");

    let oracle = estate();
    let clauses: Vec<String> = items.iter().map(|i| format!("SET {i}")).collect();
    let (_, oc) = counted(
        &oracle,
        &format!("MATCH (a:A)-[v:V]->(c:C) {} RETURN count(*)", clauses.join(" ")),
    );
    assert_eq!(count(&oc, AS_ONE), 0, "the oracle sets one property a clause: {oc:#?}");
    assert_eq!(run(&subject, EVERY_REL).rows, run(&oracle, EVERY_REL).rows);
    assert!(
        count(&c, GETS) * 3 < count(&oc, GETS),
        "one write a row read the store {} times, nine writes a row {} times",
        count(&c, GETS),
        count(&oc, GETS)
    );
    // The relationship's properties answer a match by them afterwards.
    let r = run(&subject, "MATCH (:A)-[v:V {p7: 'sbom_projection', p4: 'even'}]->(:C) RETURN count(v)");
    assert_eq!(r.rows, [vec![Value::Int(25)]]);
    let r = run(&subject, "MATCH (:A)-[v:V]->(:C) WHERE v.old IS NOT NULL RETURN count(v)");
    assert_eq!(r.rows, [vec![Value::Int(0)]], "the null removed the property");
}

/// A node's properties, with a declared index over one of them: the index
/// answers by the new value and no longer by the old.
#[test]
fn several_properties_of_a_node_are_one_write_and_its_index_follows() {
    let made = || {
        let g = estate();
        ddl(&g, "CREATE INDEX a_tag FOR (a:A) ON (a.tag)");
        run(&g, "MATCH (a:A) SET a.tag = 'before'");
        g
    };
    let subject = made();
    let (_, c) = counted(
        &subject,
        "MATCH (a:A) WHERE a.k <= 10 SET a.tag = 'after', a.n = a.k * 2, a.old = null, a.s = 'x'",
    );
    assert_eq!(count(&c, AS_ONE), 10, "{c:#?}");
    let oracle = made();
    run(
        &oracle,
        "MATCH (a:A) WHERE a.k <= 10 SET a.tag = 'after' SET a.n = a.k * 2 SET a.old = null SET a.s = 'x'",
    );
    assert_eq!(run(&subject, EVERY_NODE).rows, run(&oracle, EVERY_NODE).rows);
    for g in [&subject, &oracle] {
        assert_eq!(run(g, "MATCH (a:A {tag: 'after'}) RETURN count(a)").rows, [vec![Value::Int(10)]]);
        assert_eq!(run(g, "MATCH (a:A {tag: 'before'}) RETURN count(a)").rows, [vec![Value::Int(40)]]);
    }
}

/// An item of the run that reads the entity reads it as it was before the
/// run (ledger L-2315); a key named twice is two writes in their order;
/// items on two bindings are runs of their own.
#[test]
fn what_one_at_a_time_can_tell_apart_is_set_one_at_a_time() {
    let g = estate();
    // `a.m` reads `a.n`, which the row read unset: the three are one run.
    let (_, c) = counted(&g, "MATCH (a:A {k: 1}) SET a.n = 5, a.m = a.n + 1, a.z = 0 RETURN a.m");
    assert_eq!(run(&g, "MATCH (a:A {k: 1}) RETURN a.n, a.m, a.z").rows, [vec![
        Value::Int(5),
        Value::Null,
        Value::Int(0)
    ]]);
    assert_eq!(count(&c, AS_ONE), 1, "`a.n = 5, a.m = a.n + 1, a.z = 0` is the one run: {c:#?}");
    // The same node under another name is read as the row read it too.
    let (_, c) = counted(&g, "MATCH (a:A {k: 2}), (b:A {k: 2}) SET a.n = 7, a.m = b.n + 1");
    assert_eq!(run(&g, "MATCH (a:A {k: 2}) RETURN a.n, a.m").rows, [vec![Value::Int(7), Value::Null]]);
    assert_eq!(count(&c, AS_ONE), 1, "{c:#?}");
    // A key named twice: the later value stands.
    let (_, c) = counted(&g, "MATCH (a:A {k: 3}) SET a.n = 1, a.n = 2, a.s = 's'");
    assert_eq!(run(&g, "MATCH (a:A {k: 3}) RETURN a.n, a.s").rows, [vec![Value::Int(2), Value::Str("s".into())]]);
    assert_eq!(count(&c, AS_ONE), 0, "{c:#?}");
    // Two bindings in turn: no two items in a row on one of them.
    let (_, c) = counted(&g, "MATCH (a:A {k: 4})-[v:V]->(c:C) SET a.n = 1, v.w = 2, a.m = 3, c.q = 4");
    assert_eq!(count(&c, AS_ONE), 0, "{c:#?}");
    assert_eq!(
        run(&g, "MATCH (a:A {k: 4})-[v:V]->(c:C) RETURN a.n, v.w, a.m, c.q").rows,
        [vec![Value::Int(1), Value::Int(2), Value::Int(3), Value::Int(4)]]
    );
    // An OPTIONAL MATCH's null is set to nothing, as before.
    let r = run(&g, "MATCH (a:A {k: 5}) OPTIONAL MATCH (a)-[:NONE]->(x) SET x.p = 1, x.q = 2 RETURN count(*)");
    assert_eq!(r.rows, [vec![Value::Int(1)]]);
}

/// A run that names a property a constraint of its entity names is written
/// one property at a time, each write held to the constraint as it is made:
/// a value that breaks it is refused though a later item of the run would
/// have replaced it.
#[test]
fn an_entity_a_constraint_covers_is_held_to_it_at_each_property() {
    let g = estate();
    ddl(&g, "CREATE CONSTRAINT a_code FOR (a:A) REQUIRE a.code IS UNIQUE");
    run(&g, "MATCH (a:A {k: 1}) SET a.code = 'taken'");
    let (_, c) = counted(&g, "MATCH (a:A {k: 2}) SET a.code = 'free', a.s = 's'");
    assert_eq!(count(&c, AS_ONE), 0, "{c:#?}");
    assert_eq!(count(&c, ONE_AT_A_TIME), 1, "{c:#?}");
    assert_eq!(run(&g, "MATCH (a:A {code: 'free'}) RETURN a.k, a.s").rows, [vec![Value::Int(2), Value::Str("s".into())]]);
    // A value another node holds is refused, whatever is set beside it.
    let refused = try_run(&g, "MATCH (a:A {k: 3}) SET a.s = 's', a.code = 'taken', a.t = 't'");
    assert!(refused.is_err(), "a value another node holds was set: {refused:?}");
    // A relationship of a type no constraint covers is one write still.
    let (_, c) = counted(&g, "MATCH (a:A {k: 4})-[v:V]->(:C) SET v.x = 1, v.y = 2");
    assert_eq!(count(&c, AS_ONE), 1, "{c:#?}");
}

/// A CONSTRAINT THAT NAMES NONE OF THE RUN'S KEYS HOLDS NONE OF ITS ITEMS
/// (step 3). On an application nearly every node is under a constraint, its
/// label's unique id, and a `SET` of its other properties was N reads, N
/// marker reads and N puts. Each kind of constraint, on a node and on a
/// relationship: a run that names none of its properties is one write, the
/// constraint holds afterwards as it did, and a run that names one is held
/// to it at each property.
#[test]
fn a_constraint_that_names_none_of_the_keys_holds_none_of_the_items() {
    let g = estate();
    for declaration in [
        "CREATE CONSTRAINT a_code FOR (a:A) REQUIRE a.code IS UNIQUE",
        "CREATE CONSTRAINT a_org FOR (a:A) REQUIRE a.org IS NOT NULL",
        "CREATE CONSTRAINT a_pair FOR (a:A) REQUIRE (a.k, a.org) IS NODE KEY",
        "CREATE CONSTRAINT v_w FOR ()-[v:V]-() REQUIRE v.w IS NOT NULL",
    ] {
        ddl(&g, declaration);
    }
    run(&g, "MATCH (a:A) SET a.code = 'c' + toString(a.k)");

    // None named: one write, on a node and on a relationship.
    let (_, c) = counted(&g, "MATCH (a:A) WHERE a.k <= 10 SET a.s = 's', a.t = a.k * 2, a.old = null");
    assert_eq!(count(&c, AS_ONE), 10, "{c:#?}");
    assert_eq!(count(&c, ONE_AT_A_TIME), 0, "{c:#?}");
    let (_, c) = counted(&g, "MATCH (:A {k: 4})-[v:V]->(:C) SET v.x = 1, v.y = 2, v.old = null");
    assert_eq!(count(&c, AS_ONE), 1, "{c:#?}");
    assert_eq!(count(&c, ONE_AT_A_TIME), 0, "{c:#?}");
    assert_eq!(run(&g, "MATCH (a:A {k: 7}) RETURN a.s, a.t, a.old, a.code, a.org").rows, [vec![
        Value::Str("s".into()),
        Value::Int(14),
        Value::Null,
        Value::Str("c7".into()),
        Value::Str("o".into())
    ]]);

    // The constraints hold afterwards as they did: the node is found by its
    // unique value, a duplicate of it is refused, and so is the loss of a
    // required property.
    assert_eq!(run(&g, "MATCH (a:A {code: 'c7'}) RETURN a.k").rows, [vec![Value::Int(7)]]);
    assert!(try_run(&g, "MATCH (a:A {k: 8}) SET a.code = 'c7'").is_err(), "a duplicate of a unique value was set");
    assert!(try_run(&g, "CREATE (:A {k: 7, org: 'o', code: 'new'})").is_err(), "a duplicate of a node key was made");

    // One named, anywhere in the run: held to it at each property.
    for (what, statement, refused) in [
        ("a unique property", "MATCH (a:A {k: 9}) SET a.s = 'x', a.code = 'c9b', a.t = 1", false),
        ("a unique property, to a value another node holds", "MATCH (a:A {k: 9}) SET a.s = 'x', a.code = 'c7'", true),
        ("a required property, removed", "MATCH (a:A {k: 9}) SET a.s = 'x', a.org = null", true),
        ("a part of a node key, to a tuple another node holds", "MATCH (a:A {k: 9}) SET a.s = 'x', a.k = 7", true),
        ("a relationship's required property, removed", "MATCH (:A {k: 4})-[v:V]->(:C) SET v.x = 3, v.w = null", true),
        ("a relationship's required property, set", "MATCH (:A {k: 4})-[v:V]->(:C) SET v.x = 3, v.w = 5", false),
    ] {
        let q = parse_statement(statement).unwrap_or_else(|e| panic!("parse {statement}: {e}"));
        let (r, c) = engram_observe::with_counters(|| run_query(&g, &q, BTreeMap::new()));
        assert_eq!(count(&c, AS_ONE), 0, "{what}: {c:#?}");
        assert_eq!(count(&c, ONE_AT_A_TIME), 1, "{what}: {c:#?}");
        assert_eq!(r.is_err(), refused, "{what}: {r:?}");
    }
    assert_eq!(run(&g, "MATCH (a:A {code: 'c9b'}) RETURN a.k").rows, [vec![Value::Int(9)]]);
}

/// A row a constraint's online build has not reached yet, written by a run
/// that names none of the constraint's keys: it is left to the build, which
/// marks it when its batch comes. The write is made between the
/// declaration's commit and the backfill, where the build's hook runs.
#[test]
fn a_row_an_online_build_has_not_reached_is_left_to_the_build() {
    let g = estate();
    run(&g, "MATCH (a:A) SET a.code = 'c' + toString(a.k)");
    let seen = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let s = Arc::clone(&seen);
    engram_graph::schema::set_constraint_build_hook_for_test(Some(Box::new(move |g: &Graph| {
        let q = parse_statement("MATCH (a:A {k: 30}) SET a.s = 'during', a.t = 1").expect("parse");
        let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
        r.expect("a write beside the build");
        s.store(count(&c, AS_ONE) * 10 + count(&c, ONE_AT_A_TIME), std::sync::atomic::Ordering::SeqCst);
    })));
    ddl(&g, "CREATE CONSTRAINT a_code FOR (a:A) REQUIRE a.code IS UNIQUE");
    engram_graph::schema::set_constraint_build_hook_for_test(None);
    assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 10, "one write, between the declaration and the backfill");
    assert!(g.verify_constraint_markers().expect("verified").is_empty(), "every row is marked");
    assert_eq!(run(&g, "MATCH (a:A {code: 'c30'}) RETURN a.k, a.s").rows, [vec![Value::Int(30), Value::Str("during".into())]]);
    assert!(try_run(&g, "MATCH (a:A {k: 31}) SET a.code = 'c30'").is_err(), "the row written beside the build is held unique");
}

/// A WRITE THAT NAMES A KEY OF ONE CONSTRAINT AND NOT OF ANOTHER ON THE SAME
/// LABEL IS HELD TO THE FIRST ALONE (step 4). `:A` is under a unique `id`
/// and a required `name`. A write of `name` is held to the requirement and
/// a write of `id` to the uniqueness. A write of any other property is held
/// to neither: it reads the store as the same write does on a label under
/// no constraint, where a write of `id` reads its marker besides.
///
/// "Alone" is shown where the other constraint would refuse, were the write
/// held to it: a row that lacks `name` while the requirement is building. A
/// write of its `id`, or of a property neither names, is not refused for
/// the name the row already lacked; a write of its `name` is. The build
/// then fails on the row, which is the build's answer for it.
#[test]
fn a_write_is_held_to_the_constraints_that_name_its_key_and_to_no_other() {
    let fixture = || {
        let g = estate();
        run(&g, "MATCH (a:A) SET a.id = a.k, a.name = 'n' + toString(a.k)");
        g
    };
    let g = fixture();
    ddl(&g, "CREATE CONSTRAINT a_id FOR (a:A) REQUIRE a.id IS UNIQUE");
    ddl(&g, "CREATE CONSTRAINT a_name FOR (a:A) REQUIRE a.name IS NOT NULL");

    // A property neither names: the store is read as it is on a label under
    // no constraint, each graph having made one such write before. A write
    // of `id` reads more, so the count can tell.
    let bare = fixture();
    for each in [&g, &bare] {
        run(each, "MATCH (a:A {k: 6}) SET a.other = 0");
    }
    let (_, held) = counted(&g, "MATCH (a:A {k: 5}) SET a.other = 1");
    let (_, free) = counted(&bare, "MATCH (a:A {k: 5}) SET a.other = 1");
    assert_eq!(count(&held, GETS), count(&free, GETS), "a write neither constraint names read for one: {held:#?}");
    let (_, held) = counted(&g, "MATCH (a:A {k: 5}) SET a.id = 500");
    let (_, free) = counted(&bare, "MATCH (a:A {k: 5}) SET a.id = 500");
    assert!(count(&held, GETS) > count(&free, GETS), "the premise: a write of a unique property reads its marker");

    // Each constraint holds the write that names its key.
    assert!(try_run(&g, "MATCH (a:A {k: 3}) SET a.name = null").is_err(), "a required property was removed");
    assert!(try_run(&g, "MATCH (a:A {k: 3}) SET a.id = 4").is_err(), "a unique value another node holds was set");
    run(&g, "MATCH (a:A {k: 3}) SET a.name = 'renamed'");
    run(&g, "MATCH (a:A {k: 3}) SET a.id = 300");
    assert_eq!(run(&g, "MATCH (a:A {id: 300}) RETURN a.k, a.name").rows, [vec![
        Value::Int(3),
        Value::Str("renamed".into())
    ]]);
    assert!(try_run(&g, "MATCH (a:A {k: 4}) SET a.id = 300").is_err(), "the value a write moved to is not held unique");
    run(&g, "MATCH (a:A {k: 4}) SET a.id = 3");

    // Alone: a row that lacks `name` while the requirement builds.
    let g = fixture();
    ddl(&g, "CREATE CONSTRAINT a_id FOR (a:A) REQUIRE a.id IS UNIQUE");
    run(&g, "MATCH (a:A {k: 9}) SET a.name = null");
    let seen = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let s = Arc::clone(&seen);
    engram_graph::schema::set_constraint_build_hook_for_test(Some(Box::new(move |g: &Graph| {
        let id = try_run(g, "MATCH (a:A {k: 9}) SET a.id = 900").is_ok();
        let other = try_run(g, "MATCH (a:A {k: 9}) SET a.other = 1").is_ok();
        let name = try_run(g, "MATCH (a:A {k: 9}) SET a.name = null").is_err();
        let taken = try_run(g, "MATCH (a:A {k: 9}) SET a.id = 8").is_err();
        s.store(
            1000 + u64::from(id) * 100 + u64::from(other) * 10 + u64::from(name) + u64::from(taken) * 10_000,
            std::sync::atomic::Ordering::SeqCst,
        );
    })));
    let declared = run_stmt(
        &g,
        &parse_any("CREATE CONSTRAINT a_name FOR (a:A) REQUIRE a.name IS NOT NULL").expect("parse"),
        BTreeMap::new(),
    );
    engram_graph::schema::set_constraint_build_hook_for_test(None);
    assert_eq!(
        seen.load(std::sync::atomic::Ordering::SeqCst),
        11_111,
        "beside the build: a write of `id` and one of `other` go through, one of `name` and a taken `id` are refused"
    );
    assert!(declared.is_err(), "the build passed a row that lacks its required property");
    assert_eq!(run(&g, "MATCH (a:A {id: 900}) RETURN a.k, a.other").rows, [vec![Value::Int(9), Value::Int(1)]]);
    run(&g, "MATCH (a:A {k: 10}) SET a.name = null");
}

/// A ROW WHOSE TUPLE WAS INCOMPLETE WHEN AN ONLINE BUILD'S BACKFILL PASSED IT
/// IS MARKED BY THE WRITE THAT COMPLETES IT (step 4). The backfill marks
/// complete tuples; a row with no `code` is no member yet and is passed with
/// no marker. The write that later sets its `code` names the constraint's
/// key, so it is enforced and marks the row: as one item, and as an item
/// among several. The writes are made by the build's hook between batches,
/// after the batch that passed their rows has committed.
#[test]
fn a_row_the_backfill_passed_incomplete_is_marked_by_the_write_that_sets_its_key() {
    let g = estate();
    run(&g, "MATCH (a:A) WHERE a.k <= 40 SET a.code = 'c' + toString(a.k)");
    let seen = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let s = Arc::clone(&seen);
    engram_graph::schema::set_constraint_batch_hook_for_test(Some(Box::new(move |g: &Graph, committed: u64| {
        if committed != 1 {
            return;
        }
        run(g, "MATCH (a:A {k: 41}) SET a.code = 'late'");
        let (_, c) = counted(g, "MATCH (a:A {k: 42}) SET a.s = 's', a.code = 'later', a.t = 1");
        let refused = try_run(g, "MATCH (a:A {k: 43}) SET a.code = 'late'").is_err();
        s.store(
            100 + count(&c, ONE_AT_A_TIME) * 10 + u64::from(refused),
            std::sync::atomic::Ordering::SeqCst,
        );
    })));
    ddl(&g, "CREATE CONSTRAINT a_code FOR (a:A) REQUIRE a.code IS UNIQUE");
    engram_graph::schema::set_constraint_batch_hook_for_test(None);
    assert_eq!(
        seen.load(std::sync::atomic::Ordering::SeqCst),
        111,
        "after the first batch: both writes made, the run one at a time, a duplicate of the first refused"
    );
    let problems = g.verify_constraint_markers().expect("verified");
    assert!(problems.is_empty(), "a row the backfill passed incomplete was left with no marker: {problems:?}");
    assert_eq!(run(&g, "MATCH (a:A {code: 'late'}) RETURN a.k").rows, [vec![Value::Int(41)]]);
    assert_eq!(run(&g, "MATCH (a:A {code: 'later'}) RETURN a.k, a.s, a.t").rows, [vec![
        Value::Int(42),
        Value::Str("s".into()),
        Value::Int(1)
    ]]);
    assert!(try_run(&g, "MATCH (a:A {k: 44}) SET a.code = 'late'").is_err(), "the first row is not held unique");
    assert!(try_run(&g, "MATCH (a:A {k: 44}) SET a.code = 'later'").is_err(), "the second row is not held unique");
}

/// Outside a transaction of the statement's own (the graph's direct
/// writes), in one that is rolled back, and beside a write to the same
/// entity later in the statement.
#[test]
fn the_one_write_is_in_its_transaction_as_the_several_were() {
    let g = estate();
    g.begin_txn().expect("begin");
    run(&g, "MATCH (a:A {k: 1}) SET a.n = 1, a.m = 2, a.old = null");
    g.rollback_txn();
    assert_eq!(
        run(&g, "MATCH (a:A {k: 1}) RETURN a.n, a.m, a.old").rows,
        [vec![Value::Null, Value::Null, Value::Str("x".into())]],
        "rolled back"
    );
    g.begin_txn().expect("begin");
    run(&g, "MATCH (a:A {k: 1}) SET a.n = 1, a.m = 2 WITH a SET a.n = a.n + a.m, a.s = 's'");
    g.commit_txn().expect("commit");
    assert_eq!(
        run(&g, "MATCH (a:A {k: 1}) RETURN a.n, a.m, a.s").rows,
        [vec![Value::Int(3), Value::Int(2), Value::Str("s".into())]]
    );
}

/// A VALUE THAT READS THE GRAPH READS IT AS IT WAS BEFORE THE RUN (ledger
/// L-2315), as Neo4j's SetProperties evaluates every value before it writes:
/// through a subquery or a pattern that names no binding of the entity, by
/// `startNode()` or `endNode()`. A label between two items ends the run, and
/// the item after it reads what the run wrote. Each case: the statement, how
/// many runs of more than one item it holds, and what a probe of it must
/// answer.
#[test]
fn a_value_that_reads_the_graph_reads_it_as_it_was_before_the_run() {
    let count_flagged = "COUNT { MATCH (y:A) WHERE y.flag = true }";
    let cases: Vec<(String, u64, &str, Vec<Value>)> = vec![
        // A COUNT {} that would count the node itself by the flag the run sets.
        (
            format!("MATCH (x:A {{k: 1}}) SET x.flag = true, x.n = {count_flagged}, x.z = 0"),
            1,
            "MATCH (x:A {k: 1}) RETURN x.flag, x.n, x.z",
            vec![Value::Bool(true), Value::Int(0), Value::Int(0)],
        ),
        // An EXISTS {}.
        (
            "MATCH (x:A {k: 2}) SET x.flag = true, x.e = EXISTS { MATCH (y:A {k: 2}) WHERE y.flag = true }, x.z = 0"
                .to_string(),
            1,
            "MATCH (x:A {k: 2}) RETURN x.flag, x.e, x.z",
            vec![Value::Bool(true), Value::Bool(false), Value::Int(0)],
        ),
        // A relationship, found again by a pattern comprehension under
        // another name.
        (
            "MATCH (a:A {k: 3})-[v:V]->(:C) SET v.w = 7, v.seen = [(a)-[u:V]->() | u.w], v.z = 0".to_string(),
            1,
            "MATCH (:A {k: 3})-[v:V]->(:C) RETURN v.w, size(v.seen), v.seen[0], v.z",
            vec![Value::Int(7), Value::Int(1), Value::Int(0), Value::Int(0)],
        ),
        // A relationship, counted by a COUNT {} that names no binding at all.
        (
            "MATCH (:A {k: 4})-[v:V]->(:C) SET v.w = 9, v.n = COUNT { MATCH (:A)-[u:V]->(:C) WHERE u.w = 9 }".to_string(),
            1,
            "MATCH (:A {k: 4})-[v:V]->(:C) RETURN v.w, v.n",
            vec![Value::Int(9), Value::Int(0)],
        ),
        // `startNode()` and `endNode()` answer the node as it was before the
        // run.
        (
            "MATCH (n:A {k: 7})-[r:V]->(:C) SET n.a = 1, n.b = startNode(r).a".to_string(),
            1,
            "MATCH (n:A {k: 7}) RETURN n.a, n.b",
            vec![Value::Int(1), Value::Null],
        ),
        (
            "MATCH (:A {k: 8})-[r:V]->(c:C) SET c.a = 1, c.b = endNode(r).a".to_string(),
            1,
            "MATCH (:A {k: 8})-[:V]->(c:C) RETURN c.a, c.b",
            vec![Value::Int(1), Value::Null],
        ),
        // First in the run, or last.
        (
            format!("MATCH (x:A {{k: 5}}) SET x.n = {count_flagged}, x.flag = true, x.z = 0"),
            1,
            "MATCH (x:A {k: 5}) RETURN x.n, x.flag, x.z",
            vec![Value::Int(0), Value::Bool(true), Value::Int(0)],
        ),
        (
            "MATCH (x:A {k: 6}) SET x.p = 1, x.flag = true, x.n = COUNT { MATCH (y:A) WHERE y.flag = true AND y.p = 1 }"
                .to_string(),
            1,
            "MATCH (x:A {k: 6}) RETURN x.p, x.flag, x.n",
            vec![Value::Int(1), Value::Bool(true), Value::Int(0)],
        ),
        // A label between: two runs of one item, the second reading the first.
        (
            format!("MATCH (x:A {{k: 9}}) SET x.flag = true, x:Seen, x.n = {count_flagged}"),
            0,
            "MATCH (x:A {k: 9}) RETURN x.flag, x.n",
            vec![Value::Bool(true), Value::Int(1)],
        ),
    ];
    for (statement, runs, probe, want) in cases {
        let g = estate();
        let (_, c) = counted(&g, &statement);
        assert_eq!(count(&c, AS_ONE), runs, "{statement}: {c:#?}");
        assert_eq!(run(&g, probe).rows, [want], "{statement}");
    }
}

/// A direct call, with no transaction of its caller's: a run, and a key
/// named twice, which goes one at a time under the one transaction the call
/// opens.
#[test]
fn a_direct_call_sets_its_properties_whichever_way_it_goes() {
    let g = estate();
    let id = match run(&g, "MATCH (a:A {k: 1}) RETURN id(a)").rows[0][0] {
        Value::Int(i) => u64::try_from(i).expect("an id"),
        ref other => panic!("not an id: {other:?}"),
    };
    let (r, c) = engram_observe::with_counters(|| {
        g.set_props(true, id, &[("p", Value::Int(1)), ("q", Value::Str("s".into())), ("old", Value::Null)])
    });
    r.expect("a run");
    assert_eq!(count(&c, AS_ONE), 1, "{c:#?}");
    let (r, c) = engram_observe::with_counters(|| {
        g.set_props(true, id, &[("p", Value::Int(2)), ("t", Value::Int(7)), ("p", Value::Int(3))])
    });
    r.expect("a key named twice");
    assert_eq!(count(&c, AS_ONE), 0, "{c:#?}");
    assert_eq!(run(&g, "MATCH (a:A {k: 1}) RETURN a.p, a.q, a.t, a.old").rows, [vec![
        Value::Int(3),
        Value::Str("s".into()),
        Value::Int(7),
        Value::Null
    ]]);
}

/// An entity the statement itself made is one write as well: a node its
/// CREATE made, and the relationship a MERGE made or found, which is the
/// exposure projection's own shape (MERGE the relationship, then set what
/// it carries).
#[test]
fn an_entity_the_statement_made_is_one_write_as_well() {
    let g = estate();
    let (r, c) = counted(&g, "CREATE (n:N {k: 1}) SET n.a = 1, n.b = 2, n.k = null RETURN n.a, n.b, n.k");
    assert_eq!(r.rows, [vec![Value::Int(1), Value::Int(2), Value::Null]]);
    assert_eq!(count(&c, AS_ONE), 1, "{c:#?}");
    assert_eq!(run(&g, "MATCH (n:N) RETURN n.a, n.b, n.k").rows, [vec![
        Value::Int(1),
        Value::Int(2),
        Value::Null
    ]]);

    let merged = "MATCH (a:A)-[:V]->(c:C) MERGE (a)-[e:EXPOSED]->(c) \
                  SET e.p1 = a.org, e.p2 = c.id, e.p3 = 'x', e.old = null RETURN count(e)";
    let every_exposed = "MATCH (a:A)-[e:EXPOSED]->(:C) RETURN a.k AS k, properties(e) AS e ORDER BY k";
    let oracle = estate();
    let one_item_a_clause = "MATCH (a:A)-[:V]->(c:C) MERGE (a)-[e:EXPOSED]->(c) \
                             SET e.p1 = a.org SET e.p2 = c.id SET e.p3 = 'x' SET e.old = null RETURN count(e)";
    // Twice: the relationships are made by the first and found by the second,
    // which sets each to what it holds, and so writes nothing (ledger L-2397).
    for (pass, as_one, left) in [("made", 50, 0), ("found", 0, 50)] {
        let (r, c) = counted(&g, merged);
        assert_eq!(r.rows, [vec![Value::Int(50)]], "{pass}");
        assert_eq!((count(&c, AS_ONE), count(&c, LEFT)), (as_one, left), "{pass}: {c:#?}");
        run(&oracle, one_item_a_clause);
        assert_eq!(run(&g, every_exposed).rows, run(&oracle, every_exposed).rows, "{pass}");
    }
    let r = run(&g, "MATCH (:A)-[e:EXPOSED {p3: 'x'}]->(c:C) WHERE e.p2 = c.id RETURN count(e)");
    assert_eq!(r.rows, [vec![Value::Int(50)]]);

    // A MERGE's own arms are runs too.
    let arms = "MATCH (a:A {k: 7})-[:V]->(c:C) MERGE (a)-[e:ARMED]->(c) \
                ON CREATE SET e.made = 1, e.n = 1 ON MATCH SET e.found = 1, e.n = 2";
    let (_, c) = counted(&g, arms);
    assert_eq!(count(&c, AS_ONE), 1, "{c:#?}");
    let (_, c) = counted(&g, arms);
    assert_eq!(count(&c, AS_ONE), 1, "{c:#?}");
    assert_eq!(run(&g, "MATCH (:A {k: 7})-[e:ARMED]->(:C) RETURN e.made, e.found, e.n").rows, [vec![
        Value::Int(1),
        Value::Int(1),
        Value::Int(2)
    ]]);
}

/// Two properties of the run under declared indexes of their own and under
/// one composite index, every index declared and read before the write:
/// each answers by the new values afterwards and none by the old.
#[test]
fn declared_and_composite_indexes_follow_the_one_write() {
    let made = || {
        let g = graph();
        run(&g, "UNWIND range(1, 700) AS i CREATE (:A {k: i, p: 'old', q: i})");
        for index in [
            "CREATE INDEX a_p FOR (a:A) ON (a.p)",
            "CREATE INDEX a_q FOR (a:A) ON (a.q)",
            "CREATE INDEX a_pq FOR (a:A) ON (a.p, a.q)",
        ] {
            ddl(&g, index);
        }
        assert_eq!(run(&g, "MATCH (a:A {p: 'old'}) RETURN count(a)").rows, [vec![Value::Int(700)]]);
        assert_eq!(run(&g, "MATCH (a:A) WHERE a.q = 5 RETURN a.k").rows, [vec![Value::Int(5)]]);
        assert_eq!(run(&g, "MATCH (a:A {p: 'old', q: 5}) RETURN a.k").rows, [vec![Value::Int(5)]]);
        g
    };
    let subject = made();
    // `a.q`'s value reads `a`, so it is the run's first item.
    let (_, c) = counted(&subject, "MATCH (a:A) WHERE a.k <= 10 SET a.q = a.k + 1000, a.p = 'new', a.s = 's'");
    assert_eq!(count(&c, AS_ONE), 10, "{c:#?}");
    let oracle = made();
    run(&oracle, "MATCH (a:A) WHERE a.k <= 10 SET a.q = a.k + 1000 SET a.p = 'new' SET a.s = 's'");
    for g in [&subject, &oracle] {
        for (q, want) in [
            ("MATCH (a:A {p: 'new'}) RETURN count(a)", 10),
            ("MATCH (a:A {p: 'old'}) RETURN count(a)", 690),
            ("MATCH (a:A) WHERE a.q = 1005 RETURN count(a)", 1),
            ("MATCH (a:A) WHERE a.q = 5 RETURN count(a)", 0),
            ("MATCH (a:A) WHERE a.q >= 1000 RETURN count(a)", 10),
            ("MATCH (a:A {p: 'new', q: 1005}) RETURN count(a)", 1),
            ("MATCH (a:A {p: 'old', q: 5}) RETURN count(a)", 0),
            ("MATCH (a:A {p: 'new', q: 5}) RETURN count(a)", 0),
            ("MATCH (a:A {p: 'old', q: 11}) RETURN count(a)", 1),
        ] {
            assert_eq!(run(g, q).rows, [vec![Value::Int(want)]], "{q}");
        }
    }
    assert_eq!(run(&subject, EVERY_NODE).rows, run(&oracle, EVERY_NODE).rows);
}

/// In an explicit transaction the next statement reads the one write, by
/// the entity and by a declared index, before the commit and after it; a
/// second run over the first leaves what the two left.
#[test]
fn the_next_statement_of_its_transaction_reads_the_one_write() {
    let g = estate();
    ddl(&g, "CREATE INDEX a_tag FOR (a:A) ON (a.tag)");
    g.begin_txn().expect("begin");
    let (_, c) = counted(&g, "MATCH (a:A {k: 1}) SET a.n = 1, a.tag = 't', a.old = null");
    assert_eq!(count(&c, AS_ONE), 1, "{c:#?}");
    assert_eq!(run(&g, "MATCH (a:A {k: 1}) RETURN a.n, a.tag, a.old").rows, [vec![
        Value::Int(1),
        Value::Str("t".into()),
        Value::Null
    ]]);
    assert_eq!(run(&g, "MATCH (a:A {tag: 't'}) RETURN a.k").rows, [vec![Value::Int(1)]], "before the commit");
    run(&g, "MATCH (a:A {k: 1}) SET a.n = a.n + 1, a.tag = 'u', a.m = 5");
    g.commit_txn().expect("commit");
    assert_eq!(run(&g, "MATCH (a:A {k: 1}) RETURN a.n, a.tag, a.m, a.old").rows, [vec![
        Value::Int(2),
        Value::Str("u".into()),
        Value::Int(5),
        Value::Null
    ]]);
    assert_eq!(run(&g, "MATCH (a:A {tag: 't'}) RETURN count(a)").rows, [vec![Value::Int(0)]]);
    assert_eq!(run(&g, "MATCH (a:A {tag: 'u'}) RETURN a.k").rows, [vec![Value::Int(1)]]);
}

/// A graph whose `email` is encrypted and searchable by equality: each
/// value has a row in the blind index beside its sealed record.
fn sealed_graph() -> Graph {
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
    let mut catalog = ColumnCatalog::default();
    catalog.columns.insert("email".to_string(), ColumnDef {
        mode: Mode::Searchable,
        keys: vec![key],
        audit_reads: false,
        state: ColumnPhase::Active,
    });
    g.set_columns(catalog).expect("columns");
    g
}

fn grants(decrypt: &[&str], search: &[&str]) -> ColumnGrants {
    ColumnGrants {
        decrypt: decrypt.iter().map(|s| s.to_string()).collect(),
        search: search.iter().map(|s| s.to_string()).collect(),
    }
}

fn as_session(g: &Graph, grants: &ColumnGrants, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    g.with_columns(grants, || run_query(g, &q, BTreeMap::new()))
        .expect("keys")
        .0
        .unwrap_or_else(|e| panic!("run {src}: {e:?}"))
        .rows
}

/// An encrypted property among the run's items: its blind row moves with
/// the one write, so a search finds the entity by the new value and not by
/// the old, and a null among the items takes the row away.
#[test]
fn an_encrypted_property_of_the_run_moves_its_blind_row() {
    let writer = grants(&[], &[]);
    let search = grants(&[], &["email"]);
    let reader = grants(&["email"], &[]);
    let made = || {
        let g = sealed_graph();
        for (name, email) in [("ann", "ann@old"), ("bob", "bob@old")] {
            as_session(&g, &writer, &format!("CREATE (:P {{name: '{name}', email: '{email}', n: 0}})"));
        }
        g
    };
    let by = |g: &Graph, email: &str| as_session(g, &search, &format!("MATCH (p:P {{email: '{email}'}}) RETURN p.name"));
    let every = "MATCH (p:P) RETURN p.name, p.email, p.n, p.city ORDER BY p.name";
    let ann = || vec![vec![Value::Str("ann".into())]];

    let subject = made();
    let (_, c) = engram_observe::with_counters(|| {
        as_session(&subject, &writer, "MATCH (p:P {name: 'ann'}) SET p.n = 1, p.email = 'ann@new', p.city = 'c'")
    });
    assert_eq!(count(&c, AS_ONE), 1, "{c:#?}");
    let oracle = made();
    as_session(&oracle, &writer, "MATCH (p:P {name: 'ann'}) SET p.n = 1 SET p.email = 'ann@new' SET p.city = 'c'");
    for g in [&subject, &oracle] {
        assert_eq!(by(g, "ann@new"), ann());
        assert!(by(g, "ann@old").is_empty(), "the old value's blind row is gone");
        assert_eq!(by(g, "bob@old"), [vec![Value::Str("bob".into())]]);
    }
    assert_eq!(as_session(&subject, &reader, every), as_session(&oracle, &reader, every));
    assert_eq!(as_session(&subject, &reader, "MATCH (p:P {name: 'ann'}) RETURN p.email, p.n, p.city"), [vec![
        Value::Str("ann@new".into()),
        Value::Int(1),
        Value::Str("c".into())
    ]]);

    // A null among the items removes the property and its blind row.
    let (_, c) = engram_observe::with_counters(|| {
        as_session(&subject, &writer, "MATCH (p:P {name: 'ann'}) SET p.n = 2, p.email = null, p.city = 'd'")
    });
    assert_eq!(count(&c, AS_ONE), 1, "{c:#?}");
    as_session(&oracle, &writer, "MATCH (p:P {name: 'ann'}) SET p.n = 2 SET p.email = null SET p.city = 'd'");
    for g in [&subject, &oracle] {
        assert!(by(g, "ann@new").is_empty(), "a removed value is not found");
        assert_eq!(by(g, "bob@old"), [vec![Value::Str("bob".into())]]);
    }
    assert_eq!(as_session(&subject, &reader, every), as_session(&oracle, &reader, every));
}
