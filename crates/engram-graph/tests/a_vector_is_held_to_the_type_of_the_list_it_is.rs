//! A vector in a property meets the type of the list its coordinates are: `LIST<FLOAT NOT NULL>` of either width of
//! float, `LIST<INTEGER NOT NULL>` of any width of integer, and no other. So an embedding that
//! `db.create.setNodeVectorProperty` stores meets what Neo4j 5.26, which stores an array of floats, holds it to: at a
//! commit, at once where there is no transaction, bulk loading among it, and over what stands as the rule is made.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{SparseValue, Value, VectorValue, parse_any};
use engram_graph::{Graph, GraphError, RunError, SchemaRefusalCode, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;

const FLOATS: &str = "LIST<FLOAT NOT NULL>";
const INTEGERS: &str = "LIST<INTEGER NOT NULL>";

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

fn broke_it<T>(r: &Result<T, GraphError>) -> bool {
    matches!(r, Err(GraphError::ConstraintViolation(_)))
}

/// A node `Heron` and a relationship `WADES`, each with a `k` and no `v`.
fn stands() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ok(&g, "CREATE (:Heron {k: 1}), (:Reed)-[:WADES {k: 1}]->(:Reed)");
    g
}

/// The same, `v` of both held to `ty`.
fn held_to(ty: &str) -> Graph {
    let g = stands();
    ok(&g, &format!("CREATE CONSTRAINT FOR (n:Heron) REQUIRE n.v IS :: {ty}"));
    ok(&g, &format!("CREATE CONSTRAINT FOR ()-[r:WADES]-() REQUIRE r.v IS :: {ty}"));
    g
}

/// A vector of each kind of coordinate, and whether they are floats.
fn vectors() -> [(VectorValue, bool); 6] {
    [
        (VectorValue::I8(vec![1, 2]), false),
        (VectorValue::I16(vec![1, 2]), false),
        (VectorValue::I32(vec![1, 2]), false),
        (VectorValue::I64(vec![1, 2]), false),
        (VectorValue::F32(vec![0.5, 1.0]), true),
        (VectorValue::F64(vec![0.5, 1.0]), true),
    ]
}

/// The types asked, and whether a vector of floats and one of integers meet each.
const TYPES: [(&str, bool, bool); 6] = [
    (FLOATS, true, false),
    (INTEGERS, false, true),
    ("STRING | LIST<FLOAT NOT NULL>", true, false),
    ("LIST<INTEGER NOT NULL> | LIST<FLOAT NOT NULL>", true, true),
    ("FLOAT | INTEGER", false, false),
    ("LIST<STRING NOT NULL>", false, false),
];

/// The procedures of 5.26 store 32-bit floats, whatever numbers they are given.
#[test]
fn an_embedding_set_by_the_procedures_is_a_list_of_floats() {
    for (ty, stands, _) in TYPES {
        for q in [
            "MATCH (n:Heron {k: 1}) CALL db.create.setNodeVectorProperty(n, 'v', [0.25, 0.5])",
            "MATCH (n:Heron {k: 1}) CALL db.create.setNodeVectorProperty(n, 'v', [1, 2])",
            "MATCH ()-[r:WADES {k: 1}]->() CALL db.create.setRelationshipVectorProperty(r, 'v', [0.25, 0.5])",
        ] {
            let r = alone(&held_to(ty), q);
            assert!(r.is_ok() || !stands, "an embedding was refused under {ty}: `{q}`: {r:?}");
            assert!(stands || broke_it(&r), "an embedding stood under {ty}: `{q}`: {r:?}");
        }
    }
}

/// The commit reads what the transaction left back from its record: a value of the wrong type first, and then the
/// vector.
#[test]
fn a_commit_judges_the_vector_a_transaction_leaves() {
    for (ty, stands) in [(FLOATS, true), (INTEGERS, false)] {
        let g = held_to(ty);
        let r = alone(
            &g,
            "CREATE (n:Heron {k: 2, v: 'three'}) WITH n CALL db.create.setNodeVectorProperty(n, 'v', [0.25]) RETURN n.k",
        );
        assert!(r.is_ok() || !stands, "a vector its transaction leaves was refused under {ty}: {r:?}");
        assert!(stands || broke_it(&r), "a vector its transaction leaves stood under {ty}: {r:?}");
        assert_eq!(ok(&g, "MATCH (n:Heron {k: 2}) RETURN count(n)"), [[Value::Int(i64::from(stands))]]);
    }
}

/// By the engine's own calls, each kind of vector by each road: with no transaction, bulk loading or not, and in one.
#[test]
fn each_kind_of_vector_is_held_to_its_own_list_by_each_road() {
    let (heron, reed) = ([String::from("Heron")], [String::from("Reed")]);
    for (ty, floats, integers) in TYPES {
        for (vector, of_floats) in vectors() {
            let meets = if of_floats { floats } else { integers };
            let v = Value::Vector(Arc::new(vector));
            let props = BTreeMap::from([("v".to_string(), v.clone())]);
            for bulk in [false, true] {
                let g = held_to(ty);
                g.set_bulk_ingest(bulk).expect("bulk");
                let a = g.create_node(&heron, &BTreeMap::new()).expect("a node with no value");
                let b = g.create_node(&reed, &props).expect("a node of another label");
                let r = g.create_rel(a, "WADES", b, &BTreeMap::new()).expect("a relationship with no value");
                for (how, wrote) in [
                    ("made", g.create_node(&heron, &props).map(|_| ())),
                    ("given", g.set_prop(true, a, "v", &v)),
                    ("labelled", g.add_labels(b, &heron)),
                    ("a relationship made", g.create_rel(a, "WADES", b, &props).map(|_| ())),
                    ("a relationship given", g.set_prop(false, r, "v", &v)),
                ] {
                    assert!(wrote.is_ok() || !meets, "{v:?} was refused under {ty}, {how}, bulk {bulk}: {wrote:?}");
                    assert!(meets || broke_it(&wrote), "{v:?} stood under {ty}, {how}, bulk {bulk}: {wrote:?}");
                }
                g.set_bulk_ingest(false).expect("bulk off");
            }
            let g = held_to(ty);
            let (txn, made) = g.with_txn(g.open_txn(), || g.create_node(&heron, &props));
            made.expect("a type is asked at the commit");
            let commit = g.commit_owned(txn);
            assert!(commit.is_ok() || !meets, "{v:?} was refused under {ty} at a commit: {commit:?}");
            assert!(meets || broke_it(&commit), "{v:?} stood under {ty} at a commit: {commit:?}");
        }
    }
}

#[test]
fn a_rule_is_made_over_the_vectors_that_meet_it_and_no_others() {
    for (ty, floats, integers) in TYPES {
        for (vector, of_floats) in vectors() {
            let meets = if of_floats { floats } else { integers };
            let v = Value::Vector(Arc::new(vector));
            let props = BTreeMap::from([("v".to_string(), v.clone())]);
            let g = stands();
            let a = g.create_node(&["Heron".to_string()], &props).expect("made");
            g.create_rel(a, "WADES", a, &props).expect("made");
            for (pattern, of) in [("(e:Heron)", "node"), ("()-[e:WADES]-()", "relationship")] {
                let r = asked(&g, &format!("CREATE CONSTRAINT FOR {pattern} REQUIRE e.v IS :: {ty}"));
                assert!(r.is_ok() || !meets, "{ty} was not declared over a {of}'s {v:?}: {r:?}");
                let broken = matches!(&r, Err(e) if e.to_string().contains("does not allow"));
                assert!(meets || broken, "{ty} was declared over a {of}'s {v:?}: {r:?}");
            }
        }
    }
}

/// The rule changes neither what is stored nor what a type predicate answers of it: a vector is a VECTOR, and as an
/// expression no list.
#[test]
fn a_vector_under_the_rule_stays_a_vector() {
    let g = held_to(FLOATS);
    alone(&g, "MATCH (n:Heron {k: 1}) CALL db.create.setNodeVectorProperty(n, 'v', [0.25, 0.5])").expect("stands");
    assert_eq!(
        ok(&g, "MATCH (n:Heron {k: 1}) RETURN n.v, n.v IS :: VECTOR, n.v IS :: LIST<FLOAT NOT NULL>"),
        [[Value::Vector(Arc::new(VectorValue::F32(vec![0.25, 0.5]))), Value::Bool(true), Value::Bool(false)]]
    );
}

/// A sparse vector is no list of numbers: it meets none of the types a constraint asks for.
#[test]
fn a_sparse_vector_meets_no_type() {
    let v = Value::Sparse(Arc::new(SparseValue::from_pairs(vec![(3, 0.5)]).expect("a sparse vector")));
    for (ty, ..) in TYPES {
        let g = held_to(ty);
        let r = g.create_node(&["Heron".to_string()], &BTreeMap::from([("v".to_string(), v.clone())]));
        assert!(broke_it(&r), "a sparse vector stood under {ty}: {r:?}");
    }
}

/// A second, different type is refused in Neo4j's code and words, a relationship's as a node's, the type that stands
/// written in its one order.
#[test]
fn a_second_type_is_refused_as_a_conflict_on_nodes_and_relationships() {
    for (pattern, of, schema) in [
        ("(e:Heron)", "NODE", "(:Heron {v})"),
        ("()-[e:WADES]-()", "RELATIONSHIP", "()-[:WADES {v}]-()"),
    ] {
        let g = stands();
        ok(&g, &format!("CREATE CONSTRAINT wing FOR {pattern} REQUIRE e.v IS :: {FLOATS} | FLOAT | INTEGER"));
        match asked(&g, &format!("CREATE CONSTRAINT FOR {pattern} REQUIRE e.v IS :: STRING")) {
            Err(RunError::Graph(GraphError::SchemaRefused(r))) => {
                assert_eq!(r.code, SchemaRefusalCode::ConstraintAlreadyExists, "{of}");
                assert_eq!(r.code.status(), "Neo.ClientError.Schema.ConstraintAlreadyExists");
                assert_eq!(
                    r.message,
                    format!(
                        "Conflicting constraint already exists: Constraint( name='wing', type='{of} PROPERTY TYPE', \
                         schema={schema}, propertyType=INTEGER | FLOAT | LIST<FLOAT NOT NULL> )"
                    )
                );
            }
            other => panic!("two types were asked of one property: {of}: {other:?}"),
        }
    }
}
