//! `REQUIRE n.x IS :: T` holds every node of its label, or relationship of its type, to a value of
//! that type, or none: by each write there is, of what the transaction leaves at its commit, at
//! once where there is no transaction, and over what stands when the constraint is made. What it
//! says when it refuses is what `SHOW CONSTRAINTS` says, and never the value.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{
    AccessScope, Graph, GraphError, RunError, SchemaRefusalCode, Visibility, run_stmt, with_access,
};
use engram_key::{Namespace, Realm};
use engram_observe::with_crash_at;
use engram_store::Store;

type Rows = Vec<Vec<Value>>;
type Props = BTreeMap<String, Value>;

fn new_graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn asked(g: &Graph, q: &str) -> Result<Rows, RunError> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows)
}

fn ok(g: &Graph, q: &str) -> Rows {
    asked(g, q).unwrap_or_else(|e| panic!("`{q}`: {e}"))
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

/// `q` in an explicit transaction, committed where its RUN is answered.
fn in_a_transaction(g: &Graph, q: &str) -> Result<Rows, RunError> {
    let (txn, r) = g.with_txn(g.open_txn(), || asked(g, q));
    if r.is_ok() {
        g.commit_owned(txn).map_err(RunError::Graph)?;
    } else {
        g.rollback_owned(txn);
    }
    r
}

fn count(g: &Graph, q: &str) -> i64 {
    match ok(g, q)[0][0] {
        Value::Int(n) => n,
        ref other => panic!("`{q}`: {other:?}"),
    }
}

fn broke_it<T>(r: &Result<T, GraphError>) -> bool {
    matches!(r, Err(GraphError::ConstraintViolation(_)))
}

/// Each type a property can be of alone, and a value of it as a statement writes it.
const SCALARS: [(&str, &str); 11] = [
    ("BOOLEAN", "true"),
    ("STRING", "'three'"),
    ("INTEGER", "1"),
    ("FLOAT", "1.5"),
    ("DATE", "date('2026-01-02')"),
    ("LOCAL TIME", "localtime('10:00')"),
    ("ZONED TIME", "time('10:00Z')"),
    ("LOCAL DATETIME", "localdatetime('2026-01-02T10:00')"),
    ("ZONED DATETIME", "datetime('2026-01-02T10:00Z')"),
    ("DURATION", "duration('P1D')"),
    ("POINT", "point({x: 1, y: 2})"),
];

/// The five places a value meets a rule: a node or relationship made with it, given it, and a node
/// given the label.
const PLACES: [&str; 5] = [
    "CREATE (:Kelp {v: VALUE})",
    "MATCH (n:Kelp {k: 1}) SET n.v = VALUE",
    "CREATE (n {v: VALUE}) WITH n SET n:Kelp",
    "CREATE (:End)-[:GREW {v: VALUE}]->(:End)",
    "MATCH ()-[r:GREW {k: 1}]->() SET r.v = VALUE",
];

#[test]
fn every_kind_of_value_meets_its_own_type_alone_in_each_of_the_places_it_is_written() {
    let mut types: Vec<String> = Vec::new();
    let mut values: Vec<(String, String)> = Vec::new();
    for (ty, value) in SCALARS {
        types.extend([ty.to_string(), format!("LIST<{ty} NOT NULL>")]);
        values.push((value.to_string(), ty.to_string()));
        values.push((format!("[{value}, {value}]"), format!("LIST<{ty} NOT NULL>")));
    }
    for ty in &types {
        let g = new_graph();
        ok(&g, "CREATE (:Kelp {k: 1}), (:End)-[:GREW {k: 1}]->(:End)");
        ok(&g, &format!("CREATE CONSTRAINT FOR (n:Kelp) REQUIRE n.v IS :: {ty}"));
        ok(&g, &format!("CREATE CONSTRAINT FOR ()-[r:GREW]-() REQUIRE r.v IS :: {ty}"));
        let list = ty.starts_with("LIST");
        let mut tried: Vec<(&str, bool)> = values.iter().map(|(v, of)| (v.as_str(), of == ty)).collect();
        tried.extend([("[]", list), ("null", true)]);
        for (value, meets) in tried {
            for place in PLACES {
                let q = place.replace("VALUE", value);
                let r = alone(&g, &q);
                if meets {
                    assert!(r.is_ok(), "a value of the type asked for was refused: {ty}: `{q}`: {r:?}");
                } else {
                    assert!(broke_it(&r), "a value of another type stood: {ty}: `{q}`: {r:?}");
                }
            }
        }
    }
}

#[test]
fn a_union_meets_each_of_its_members_and_no_other() {
    let g = new_graph();
    ok(&g, "CREATE CONSTRAINT FOR (n:Kelp) REQUIRE n.v IS TYPED INT | LIST<STRING NOT NULL>");
    for (value, meets) in [("1", true), ("['a']", true), ("[]", true), ("1.0", false), ("'a'", false), ("[1]", false)] {
        let r = alone(&g, &format!("CREATE (:Kelp {{v: {value}}})"));
        assert_eq!(r.is_ok(), meets, "{value} under a union: {r:?}");
    }
}

/// A statement is judged by what it leaves, and a transaction by what it leaves at its commit.
#[test]
fn a_transaction_is_judged_by_the_type_it_leaves() {
    let graph = || {
        let g = new_graph();
        ok(&g, "CREATE CONSTRAINT FOR (n:Kelp) REQUIRE n.v IS :: INTEGER");
        ok(&g, "CREATE CONSTRAINT FOR ()-[r:GREW]-() REQUIRE r.v IS :: INTEGER");
        g
    };
    for q in [
        "CREATE (n:Kelp {v: 'three'}) SET n.v = 3",
        "CREATE (n:Kelp {v: 'three'}) SET n.v = null",
        "CREATE (n:Kelp {v: 'three'}) SET n = {k: 1}",
        "CREATE (n:Kelp {v: 'three'}) REMOVE n:Kelp",
        "CREATE (n:Kelp {v: 'three'}) DELETE n",
        "MERGE (n:Kelp {k: 1}) ON CREATE SET n.v = 'three' SET n.v = 3",
        "CREATE (:End)-[r:GREW {v: 'three'}]->(:End) SET r.v = 3",
        "CREATE (:End)-[r:GREW {v: 'three'}]->(:End) DELETE r",
    ] {
        let g = graph();
        let r = alone(&g, q);
        assert!(r.is_ok(), "a type its statement keeps in the end refused it: `{q}`: {r:?}");
    }
    for q in [
        "CREATE (n:Kelp {v: 3}) SET n.v = 'three'",
        "CREATE (n:Kelp {v: 3}) SET n += {v: 'three'}",
        "CREATE (n:Kelp {v: 3}) SET n = {v: 'three', k: 1}",
        "CREATE (n:Kelp) SET n.v = 3 SET n.v = 3.0",
        "CREATE (:End)-[r:GREW {v: 3}]->(:End) SET r += {v: 'three'}",
    ] {
        let g = graph();
        let r = alone(&g, q);
        assert!(broke_it(&r), "a statement that leaves a value of another type stood: `{q}`: {r:?}");
        assert_eq!(count(&g, "MATCH (n) RETURN count(n)"), 0, "a refused statement left something: `{q}`");
    }
    // Two statements of one transaction: the first answers, and the commit judges.
    for (then, stands) in [("MATCH (n:Kelp) SET n.v = 3", true), ("MATCH (n:Kelp) SET n.k = 3", false)] {
        let g = graph();
        let (txn, r) = g.with_txn(g.open_txn(), || {
            asked(&g, "CREATE (:Kelp {v: 'three'})")?;
            asked(&g, then)
        });
        assert!(r.is_ok(), "a value of another type was refused before its commit: {r:?}");
        assert_eq!(g.commit_owned(txn).is_ok(), stands, "the commit after `{then}`");
        assert_eq!(count(&g, "MATCH (n) RETURN count(n)"), i64::from(stands));
    }
}

/// With no transaction there is no commit to wait for, bulk loading among it.
#[test]
fn a_write_with_no_transaction_around_it_is_refused_at_once() {
    let (kelp, end) = ([String::from("Kelp")], [String::from("End")]);
    let wrong: Props = BTreeMap::from([("v".to_string(), Value::Str("three".into()))]);
    let three = Value::Str("three".into());
    for bulk in [false, true] {
        let g = new_graph();
        ok(&g, "CREATE CONSTRAINT FOR (n:Kelp) REQUIRE n.v IS :: INTEGER");
        ok(&g, "CREATE CONSTRAINT FOR ()-[r:GREW]-() REQUIRE r.v IS :: INTEGER");
        g.set_bulk_ingest(bulk).expect("bulk");
        let a = g.create_node(&kelp, &BTreeMap::new()).expect("a node with no value");
        let b = g.create_node(&end, &wrong).expect("a node of another label");
        let r = g.create_rel(a, "GREW", b, &BTreeMap::new()).expect("a relationship with no value");
        let results = [
            ("made", g.create_node(&kelp, &wrong).map(|_| ())),
            ("given", g.set_prop(true, a, "v", &three)),
            ("labelled", g.add_labels(b, &kelp)),
            ("a relationship made", g.create_rel(a, "GREW", b, &wrong).map(|_| ())),
            ("a relationship given", g.set_prop(false, r, "v", &three)),
        ];
        for (how, r) in results {
            assert!(broke_it(&r), "a value of another type stood, {how}, bulk {bulk}: {r:?}");
        }
        g.set_bulk_ingest(false).expect("bulk off");
        assert_eq!(count(&g, "MATCH (n:Kelp) WHERE n.v IS NOT NULL RETURN count(n)"), 0, "bulk {bulk}");
        assert_eq!(count(&g, "MATCH ()-[r:GREW]->() RETURN count(r)"), 1, "bulk {bulk}");
    }
}

/// `[1, 2.5]` is stored as `[1.0, 2.5]`, and is judged as that by each road; a list with a null in
/// it is no property, whatever is asked.
#[test]
fn a_list_of_integers_and_floats_is_the_list_of_floats_it_is_stored_as() {
    for (ty, stands) in [("LIST<FLOAT NOT NULL>", true), ("LIST<INTEGER NOT NULL>", false)] {
        let graph = || {
            let g = new_graph();
            ok(&g, "CREATE (:Kelp {k: 1}), (:End)-[:GREW {k: 1}]->(:End)");
            ok(&g, &format!("CREATE CONSTRAINT FOR (n:Kelp) REQUIRE n.v IS :: {ty}"));
            ok(&g, &format!("CREATE CONSTRAINT FOR ()-[r:GREW]-() REQUIRE r.v IS :: {ty}"));
            g
        };
        let g = graph();
        for place in PLACES {
            for list in ["[1, 2.5]", "[2.5, 1]"] {
                let q = place.replace("VALUE", list);
                let r = alone(&g, &q);
                assert_eq!(r.is_ok(), stands, "{ty}: `{q}`: {r:?}");
                assert!(stands || broke_it(&r), "{ty}: `{q}`: {r:?}");
            }
            let q = place.replace("VALUE", "[1.5, null]");
            let r = alone(&g, &q);
            assert!(
                broke_it(&r) || matches!(&r, Err(GraphError::NotStorable(_))),
                "a list with a null in it was stored, or refused for something else: {ty}: `{q}`: {r:?}"
            );
        }
        // With no transaction, where a node is asked before its record is made.
        let list = Value::List(Arc::new(vec![Value::Int(1), Value::Float(2.5)]));
        for bulk in [false, true] {
            let g = graph();
            g.set_bulk_ingest(bulk).expect("bulk");
            let made = g.create_node(&["Kelp".to_string()], &BTreeMap::from([("v".to_string(), list.clone())]));
            assert!(made.is_ok() || !stands, "a list stored as floats was refused as it was made, bulk {bulk}: {made:?}");
            assert!(stands || broke_it(&made), "bulk {bulk}: {made:?}");
            g.set_bulk_ingest(false).expect("bulk off");
        }
    }
}

/// Over what stands: declared where all of it is of the type, or missing, and otherwise refused in
/// words that tell no value, and gone. By a statement of its own and at a COMMIT.
#[test]
fn a_constraint_is_not_made_over_a_value_of_another_type() {
    for run in [asked as fn(&Graph, &str) -> Result<Rows, RunError>, in_a_transaction] {
        for (over, misfit, declare, what) in [
            (
                "UNWIND range(1, 2500) AS i CREATE (:Kelp {k: i, v: i}) CREATE (:Kelp)",
                "MATCH (n:Kelp {k: 2400}) SET n.v = 'three'",
                "CREATE CONSTRAINT v_type FOR (n:Kelp) REQUIRE n.v IS :: INTEGER",
                "node",
            ),
            (
                "CREATE (:End)-[:GREW {k: 2400, v: 1}]->(:End)-[:GREW]->(:End)",
                "MATCH ()-[r:GREW {k: 2400}]->() SET r.v = 'three'",
                "CREATE CONSTRAINT v_type FOR ()-[r:GREW]-() REQUIRE r.v IS :: INTEGER",
                "relationship",
            ),
        ] {
            let g = new_graph();
            ok(&g, over);
            ok(&g, misfit);
            let Err(e) = run(&g, declare) else {
                panic!("a type rule was declared over data that breaks it: `{declare}`");
            };
            let e = e.to_string();
            let want = format!("an existing {what} holds a value of `v` that `v_type` does not allow");
            assert!(e.contains(&want), "{e}");
            assert!(!e.contains("three") && !e.contains("STRING"), "a refusal told a value: {e}");
            assert_eq!(ok(&g, "SHOW CONSTRAINTS").len(), 0, "a refused constraint is listed");
            ok(&g, &misfit.replace("SET n.v = 'three'", "SET n.v = 3").replace("SET r.v = 'three'", "SET r.v = 3"));
            run(&g, declare).unwrap_or_else(|e| panic!("over data that keeps it: {e}"));
            assert!(broke_it(&alone(&g, misfit)), "declared, and not enforced: `{misfit}`");
        }
    }
}

/// Listed with its type in its one form, and gone once it is dropped; `ENCRYPT` finds it by its
/// property.
#[test]
fn it_is_listed_and_dropped_like_any_other() {
    let s = |x: &str| Value::Str(x.into());
    let one = |x: &str| Value::List(vec![s(x)].into());
    let g = new_graph();
    ok(&g, "CREATE CONSTRAINT a FOR (n:Kelp) REQUIRE n.v IS :: INTEGER | FLOAT");
    ok(&g, "CREATE CONSTRAINT b FOR ()-[r:GREW]-() REQUIRE r.v :: ARRAY<VARCHAR NOT NULL>");
    let row = |name: &str, ty: &str, of: &str, on: &str, asks: &str| {
        vec![Value::Null, s(name), s(ty), s(of), one(on), one("v"), Value::Null, s(asks)]
    };
    assert_eq!(
        ok(&g, "SHOW CONSTRAINTS"),
        [
            row("a", "NODE_PROPERTY_TYPE", "NODE", "Kelp", "INTEGER | FLOAT"),
            row("b", "RELATIONSHIP_PROPERTY_TYPE", "RELATIONSHIP", "GREW", "LIST<STRING NOT NULL>"),
        ]
    );
    assert_eq!(g.schema_on_property("v").expect("the schema"), ["a", "b"], "an ENCRYPT of `v` would pass it by");
    assert!(broke_it(&alone(&g, "CREATE (:Kelp {v: 'three'})")));
    ok(&g, "DROP CONSTRAINT a");
    ok(&g, "DROP CONSTRAINT b");
    assert_eq!(ok(&g, "SHOW CONSTRAINTS").len(), 0);
    alone(&g, "CREATE (:Kelp {v: 'three'})-[:GREW {v: 1}]->(:End)").expect("nothing holds it");
}

/// The same type again is the same rule, in whatever words; another type of the same property is
/// refused, and any other kind of rule stands beside it.
#[test]
fn one_property_is_asked_for_one_type() {
    let first = "CREATE CONSTRAINT mine FOR (n:Kelp) REQUIRE n.v IS :: INTEGER | FLOAT";
    for run in [asked as fn(&Graph, &str) -> Result<Rows, RunError>, in_a_transaction] {
        let g = new_graph();
        ok(&g, first);
        run(&g, "CREATE CONSTRAINT IF NOT EXISTS FOR (n:Kelp) REQUIRE n.v IS TYPED FLOAT | INT").expect("the same rule");
        for q in [
            "CREATE CONSTRAINT FOR (n:Kelp) REQUIRE n.v IS :: FLOAT",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (n:Kelp) REQUIRE n.v IS :: FLOAT",
            "CREATE CONSTRAINT other IF NOT EXISTS FOR (n:Kelp) REQUIRE n.v IS :: STRING",
        ] {
            match run(&g, q) {
                Err(RunError::Graph(GraphError::SchemaRefused(r))) => {
                    assert_eq!(r.code, SchemaRefusalCode::ConstraintAlreadyExists, "`{q}`");
                    assert_eq!(
                        r.message,
                        "Conflicting constraint already exists: Constraint( name='mine', type='NODE PROPERTY TYPE', \
                         schema=(:Kelp {v}), propertyType=INTEGER | FLOAT )",
                        "`{q}`"
                    );
                }
                other => panic!("two types were asked of one property: `{q}`: {other:?}"),
            }
        }
        assert_eq!(ok(&g, "SHOW CONSTRAINTS").len(), 1);
        for q in [
            "CREATE CONSTRAINT IF NOT EXISTS FOR (n:Kelp) REQUIRE n.v IS NOT NULL",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (n:Kelp) REQUIRE n.v IS UNIQUE",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (n:Kelp) REQUIRE n.w IS :: STRING",
            "CREATE CONSTRAINT IF NOT EXISTS FOR ()-[r:Kelp]-() REQUIRE r.v IS :: STRING",
        ] {
            run(&g, q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
        }
        assert_eq!(ok(&g, "SHOW CONSTRAINTS").len(), 5, "each stands beside the first");
    }
}

/// A file of this process's own, gone at the end.
struct Wal(PathBuf);

impl Wal {
    fn new(tag: &str) -> Wal {
        let p = std::env::temp_dir().join(format!("engram-type-rule-{tag}-{}.wal", std::process::id()));
        let _ = std::fs::remove_file(&p);
        Wal(p)
    }

    fn graph(&self) -> Graph {
        Graph::new(Store::open_wal(&self.0).expect("open"), Realm(1), Namespace(1))
    }
}

impl Drop for Wal {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A server stopped between two batches of the build: the rule stands, with its type, and is
/// enforced; the next start finishes it, or drops it where the data breaks it.
#[test]
fn a_build_stopped_between_batches_keeps_its_type() {
    const DECLARE: &str = "CREATE CONSTRAINT v_type FOR (n:Kelp) REQUIRE n.v IS :: INTEGER | STRING";
    let asks = |g: &Graph| ok(g, "SHOW CONSTRAINTS").into_iter().map(|r| r[7].clone()).collect::<Vec<_>>();
    // In the one order a union has, whichever it was declared in.
    let its_type = [Value::Str("STRING | INTEGER".into())];
    for (tag, setup, keeps) in [("kept", "RETURN 1", true), ("broken", "MATCH (n:Kelp {k: 2999}) SET n.v = 1.5", false)] {
        let wal = Wal::new(tag);
        {
            let g = wal.graph();
            ok(&g, "UNWIND range(1, 3000) AS i CREATE (:Kelp {k: i, v: i})");
            ok(&g, setup);
            let stopped = with_crash_at("graph.constraint build between batches", || asked(&g, DECLARE));
            assert!(stopped.is_err(), "the premise: the build is stopped");
        }
        let mut g = wal.graph();
        assert_eq!(asks(&g), its_type, "a building rule lost its type");
        assert!(broke_it(&alone(&g, "CREATE (:Kelp {v: 1.5})")), "a building rule is not enforced");
        let lines = g.resume_constraint_builds().expect("resumed");
        if keeps {
            assert_eq!(lines, ["`v_type` finished building"]);
            assert_eq!(asks(&g), its_type, "a finished rule lost its type");
            drop(g);
            g = wal.graph();
            assert_eq!(asks(&g), its_type, "a rule lost its type over a start");
            assert!(broke_it(&alone(&g, "CREATE (:Kelp {v: 1.5})")), "a rule is not enforced after a start");
            alone(&g, "CREATE (:Kelp {v: 'three'})").expect("of a type it allows");
        } else {
            assert_eq!(lines.len(), 1);
            assert!(lines[0].contains("was dropped") && lines[0].contains("does not allow"), "{lines:?}");
            assert!(asks(&g).is_empty(), "a dropped rule is listed");
        }
        // An older version's rebuild of markers that are not there has nothing to do.
        assert_eq!(g.upgrade_constraint_markers().expect("the look at a start"), (0, vec![]));
    }
}

fn only(labels: &[&str], denied: &[&str]) -> Option<Arc<AccessScope>> {
    let set = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<BTreeSet<String>>();
    Some(Arc::new(AccessScope {
        labels: Visibility { only: Some(set(labels)), hidden: BTreeSet::new() },
        denied_props: set(denied),
        ..AccessScope::default()
    }))
}

/// The refusal names the rule, never the value, to a session the listing shows it to, and to any
/// other says what a missing property's does: by a write on its own, at a COMMIT, and at once.
#[test]
fn a_refusal_says_no_more_than_the_listing() {
    let g = new_graph();
    ok(&g, "CREATE (:Kelp:Audit {name: 'ann'}), (:Kelp {name: 'cat', v: 'three'})");
    ok(&g, "CREATE CONSTRAINT FOR (a:Audit) REQUIRE a.v IS :: INTEGER | FLOAT");
    const NAMED: &str = "constraint violation: `Audit`.`v` must be INTEGER | FLOAT";
    const NOT: &str = "constraint violation: a constraint refused the write";
    let set = "MATCH (n:Kelp {name: 'ann'}) SET n.v = 'three'";
    // The rule comes over a value that is there: the statement names no property of it.
    let label = "MATCH (n:Kelp {name: 'cat'}) SET n:Audit";
    let blind = only(&["Kelp", "Audit"], &["v"]);
    for (scope, q, want) in [
        (None, set, NAMED),
        (None, label, NAMED),
        (only(&["Kelp", "Audit"], &[]), set, NAMED),
        (only(&["Kelp", "Audit"], &[]), label, NAMED),
        (only(&["Kelp"], &[]), set, NOT),
        (blind.clone(), label, NOT),
    ] {
        let of_its_own = with_access(scope.clone(), || alone(&g, q)).expect_err("the rule holds");
        assert_eq!(of_its_own.to_string(), want, "a statement on its own under {scope:?}: `{q}`");
        let (txn, r) = g.with_txn(g.open_txn(), || with_access(scope.clone(), || asked(&g, q)));
        r.expect("answered before its commit");
        let at_commit = g.commit_owned(txn).expect_err("the rule holds");
        assert_eq!(at_commit.to_string(), want, "a COMMIT, its write under {scope:?}: `{q}`");
    }
    // One that names a property denied to it is refused before it runs, and told nothing of a rule.
    let e = with_access(blind, || asked(&g, set)).expect_err("`v` is denied to it").to_string();
    assert!(e.contains("`v` is not readable by this session") && !e.contains("constraint"), "{e}");
    // At once, where there is no transaction.
    let labels = [String::from("Audit")];
    let props = BTreeMap::from([("v".to_string(), Value::Str("three".into()))]);
    assert_eq!(g.create_node(&labels, &props).expect_err("the rule holds").to_string(), NAMED);
    // THE CONTROL: the same writes with a value of a type it allows.
    alone(&g, &set.replace("'three'", "3")).expect("a value it allows");
    ok(&g, "MATCH (n:Kelp {name: 'cat'}) SET n.v = 3");
    alone(&g, label).expect("over a value it allows");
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

/// What a node or relationship has: whether the rule holds it, and its value.
type Held = BTreeMap<u64, (bool, Value)>;

/// Nodes under `INTEGER | FLOAT` where they are `Kelp`, relationships under `STRING` where they are
/// `GREW`.
fn stands(nodes: &Held, rels: &Held) -> bool {
    nodes.values().all(|(kelp, v)| !kelp || matches!(v, Value::Int(_) | Value::Float(_) | Value::Null))
        && rels.values().all(|(grew, v)| !grew || matches!(v, Value::Str(_) | Value::Null))
}

fn made(g: &Graph, q: &str) -> Result<u64, RunError> {
    match asked(g, q)?[0][0] {
        Value::Int(i) => Ok(i as u64),
        ref other => panic!("`{q}`: {other:?}"),
    }
}

/// One write drawn, made on the graph by a statement or by the engine's call, and on the model.
fn write(g: &Graph, nodes: &mut Held, rels: &mut Held, d: &mut Draw, cypher: bool) -> Result<(), RunError> {
    let (text, value) = [
        ("1", Value::Int(1)),
        ("1.5", Value::Float(1.5)),
        ("'s'", Value::Str("s".into())),
        ("null", Value::Null),
    ][d.below(4)]
        .clone();
    let ruled = d.below(2) == 0;
    let props: Props = BTreeMap::from([("v".to_string(), value.clone())]);
    let pick = |d: &mut Draw, of: &Held| of.keys().copied().nth(d.below(of.len().max(1)));
    match (d.below(8), pick(d, nodes), pick(d, rels)) {
        (2, Some(id), _) => {
            if cypher {
                let verb = if ruled { "SET" } else { "REMOVE" };
                asked(g, &format!("MATCH (n) WHERE id(n) = {id} {verb} n:Kelp"))?;
            } else if ruled {
                g.add_labels(id, &["Kelp".into()])?;
            } else {
                g.remove_labels(id, &["Kelp".into()])?;
            }
            nodes.get_mut(&id).expect("of the model").0 = ruled;
        }
        (3 | 4, Some(id), _) => {
            if cypher {
                asked(g, &format!("MATCH (n) WHERE id(n) = {id} SET n += {{v: {text}}}"))?;
            } else {
                g.set_prop(true, id, "v", &value)?;
            }
            nodes.get_mut(&id).expect("of the model").1 = value;
        }
        (5, Some(id), _) => {
            let ty = if ruled { "GREW" } else { "PLAIN" };
            let rel = if cypher {
                made(g, &format!("MATCH (n) WHERE id(n) = {id} CREATE (n)-[r:{ty}]->(n) SET r.v = {text} RETURN id(r)"))?
            } else {
                g.create_rel(id, ty, id, &props)?
            };
            rels.insert(rel, (ruled, value));
        }
        (6, _, Some(id)) => {
            if cypher {
                asked(g, &format!("MATCH ()-[r]->() WHERE id(r) = {id} SET r.v = {text}"))?;
            } else {
                g.set_prop(false, id, "v", &value)?;
            }
            rels.get_mut(&id).expect("of the model").1 = value;
        }
        (7, _, Some(id)) => {
            if cypher {
                asked(g, &format!("MATCH ()-[r]->() WHERE id(r) = {id} DELETE r"))?;
            } else {
                g.delete_rel(id)?;
            }
            rels.remove(&id);
        }
        _ => {
            let label = if ruled { "Kelp" } else { "Sand" };
            let id = if cypher {
                made(g, &format!("CREATE (n:{label}) SET n.v = {text} RETURN id(n)"))?
            } else {
                g.create_node(&[label.to_string()], &props)?
            };
            nodes.insert(id, (ruled, value));
        }
    }
    Ok(())
}

/// A thousand transactions of one to six writes by each road: one commits exactly where the model
/// says every value is of its rule's type at the end, and one refused leaves nothing.
#[test]
fn random_transactions_stand_exactly_where_their_end_keeps_every_type() {
    for cypher in [true, false] {
        let g = new_graph();
        ok(&g, "CREATE CONSTRAINT FOR (n:Kelp) REQUIRE n.v IS :: INTEGER | FLOAT");
        ok(&g, "CREATE CONSTRAINT FOR ()-[r:GREW]-() REQUIRE r.v IS :: STRING");
        let (mut nodes, mut rels, mut d) = (Held::new(), Held::new(), Draw(0x9E37_79B9_7F4A_7C15));
        let (mut stood, mut refused) = (0, 0);
        for round in 0..1_000 {
            let (mut n, mut r) = (nodes.clone(), rels.clone());
            let mut txn = g.open_txn();
            for _ in 0..1 + d.below(6) {
                let (back, wrote) = g.with_txn(txn, || write(&g, &mut n, &mut r, &mut d, cypher));
                assert!(wrote.is_ok(), "by statements {cypher}, round {round}: refused before its commit: {wrote:?}");
                txn = back;
            }
            match g.commit_owned(txn) {
                Ok(()) => {
                    assert!(stands(&n, &r), "by statements {cypher}, round {round}: a broken type was let through");
                    (nodes, rels) = (n, r);
                    stood += 1;
                }
                Err(GraphError::ConstraintViolation(why)) => {
                    assert!(!stands(&n, &r), "by statements {cypher}, round {round}: a kept type was refused: {why}");
                    refused += 1;
                }
                Err(e) => panic!("by statements {cypher}, round {round}: {e}"),
            }
        }
        for (what, held) in [("MATCH (n)", &nodes), ("MATCH ()-[n]->()", &rels)] {
            let there: BTreeMap<u64, Value> = ok(&g, &format!("{what} RETURN id(n), n.v"))
                .into_iter()
                .map(|r| if let Value::Int(i) = r[0] { (i as u64, r[1].clone()) } else { panic!("{r:?}") })
                .collect();
            let model: BTreeMap<u64, Value> = held.iter().map(|(id, (_, v))| (*id, v.clone())).collect();
            assert_eq!(there, model, "by statements {cypher}: the graph is not the model");
        }
        assert!(stood > 100 && refused > 100, "the premise: both ends are met: {stood} stood, {refused} refused");
    }
}
