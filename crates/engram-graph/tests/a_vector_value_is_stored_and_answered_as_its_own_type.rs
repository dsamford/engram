#![allow(non_snake_case)]
//! The VECTOR value type (the remediation plan's D3; Neo4j 2025.10):
//! `vector(value, dimension, coordinateType)` builds a value of its own type,
//! which a property stores at its coordinates' width under the vector tags,
//! reads back as the same type, and the vector index reads as it reads a
//! numeric list.
//!
//! What the engine is held to:
//!
//! * every coordinate type round-trips through a property, at its width —
//!   an INTEGER8 vector is one byte a coordinate, not eight;
//! * a vector index answers over VECTOR properties and list properties alike;
//! * `ORDER BY` places vectors after the temporals and before the lists, and
//!   orders two vectors by coordinate type, then dimension, then coordinates;
//! * DISTINCT and grouping keep vectors of different types apart;
//! * a vector equals only a vector of the same type and coordinates, and is
//!   refused inside a list property, as Neo4j refuses it.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, VectorValue, parse_any};
use engram_graph::{Graph, QueryResult, encode_prop, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn one(g: &Graph, src: &str) -> Value {
    run(g, src).rows[0][0].clone()
}

fn vector(v: VectorValue) -> Value {
    Value::Vector(Arc::new(v))
}

#[test]
fn every_coordinate_type_is_stored_at_its_width_and_read_back() {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let cases = [
        ("INT8", vector(VectorValue::I8(vec![1, -2, 127])), 3),
        ("INT16", vector(VectorValue::I16(vec![1, -2, 300])), 6),
        ("INT32", vector(VectorValue::I32(vec![1, -2, 70_000])), 12),
        ("INTEGER", vector(VectorValue::I64(vec![1, -2, 1 << 40])), 24),
        ("FLOAT32", vector(VectorValue::F32(vec![0.5, -2.0, 0.1])), 12),
        ("FLOAT", vector(VectorValue::F64(vec![0.5, -2.0, 0.1])), 24),
    ];
    let literal = |want: &Value| match want {
        Value::Vector(v) => {
            let xs: Vec<String> = v.to_values().iter().map(|x| match x {
                Value::Int(n) => n.to_string(),
                Value::Float(f) => format!("{f:?}"),
                other => panic!("{other:?}"),
            }).collect();
            format!("[{}]", xs.join(", "))
        }
        other => panic!("{other:?}"),
    };
    for (i, (ty, want, bytes)) in cases.iter().enumerate() {
        run(&g, &format!("CREATE (:N {{i: {i}, v: vector({}, 3, {ty})}})", literal(want)));
        assert_eq!(one(&g, &format!("MATCH (n:N {{i: {i}}}) RETURN n.v")), *want, "{ty}");
        // Tag, the u32 byte length, then the coordinates at their width.
        assert_eq!(encode_prop(want).expect("encodes").len(), 1 + 4 + bytes, "{ty}");
    }
    // What the store holds reads back the same through another graph.
    let again = Graph::new(store, Realm(1), Namespace(1));
    for (i, (ty, want, _)) in cases.iter().enumerate() {
        assert_eq!(one(&again, &format!("MATCH (n:N {{i: {i}}}) RETURN n.v")), *want, "{ty}");
    }
    assert_eq!(
        one(&g, "MATCH (n:N {i: 4}) RETURN toString(n.v)"),
        Value::Str("vector([0.5, -2.0, 0.1], 3, FLOAT32 NOT NULL)".into())
    );
}

#[test]
fn a_vector_index_reads_vector_properties_as_it_reads_lists() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE VECTOR INDEX d FOR (n:D) ON n.e");
    for i in 0..40i64 {
        let x = (i as f64 * 0.3).sin();
        let y = (i as f64 * 0.3).cos();
        // Half as FLOAT32 vectors, half as lists of the same f32 values.
        let (xf, yf) = (f64::from(x as f32), f64::from(y as f32));
        if i % 2 == 0 {
            run(&g, &format!("CREATE (:D {{i: {i}, e: vector([{xf:?}, {yf:?}], 2, FLOAT32)}})"));
        } else {
            run(&g, &format!("CREATE (:D {{i: {i}, e: [{xf:?}, {yf:?}]}})"));
        }
    }
    let (hits, plan) = g.vector_query("d", 40, &[0.3, 0.9]).expect("query");
    assert_eq!(plan.eligible, 40, "every row indexed, whichever type holds it");
    assert_eq!(hits.len(), 40);
    // Through Cypher, with a VECTOR as the query.
    let r = run(
        &g,
        "CALL db.index.vector.queryNodes('d', 3, vector([0.3, 0.9], 2, FLOAT32)) \
         YIELD node, score RETURN node.i AS i ORDER BY score DESC",
    );
    assert_eq!(r.rows.len(), 3);
}

#[test]
fn order_by_places_vectors_between_the_temporals_and_the_lists() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let r = run(
        &g,
        "UNWIND [[1], vector([1], 1, FLOAT32), vector([1, 2], 2, INT8), duration('P1D'), \
                 vector([2], 1, INT8), vector([1], 1, INT8)] AS x \
         RETURN x ORDER BY x",
    );
    let got: Vec<Value> = r.rows.into_iter().map(|row| row[0].clone()).collect();
    assert!(matches!(got[0], Value::Duration { .. }), "{got:?}");
    assert_eq!(
        got[1..],
        [
            vector(VectorValue::I8(vec![1])),
            vector(VectorValue::I8(vec![2])),
            vector(VectorValue::I8(vec![1, 2])),
            vector(VectorValue::F32(vec![1.0])),
            Value::List(vec![Value::Int(1)].into()),
        ],
        "by coordinate type, then dimension, then coordinates"
    );
}

#[test]
fn distinct_keeps_vectors_of_different_types_apart() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    assert_eq!(
        one(
            &g,
            "UNWIND [vector([1], 1, INT8), vector([1], 1, INT8), vector([1], 1, INT16), [1]] AS x \
             RETURN count(DISTINCT x)"
        ),
        Value::Int(3)
    );
}

#[test]
fn a_vector_equals_only_its_own_kind_and_is_refused_inside_a_list() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:N {v: vector([1, 2], 2, INT8)})");
    assert_eq!(one(&g, "MATCH (n:N {v: vector([1, 2], 2, INT8)}) RETURN count(n)"), Value::Int(1));
    assert_eq!(one(&g, "MATCH (n:N) WHERE n.v = vector([1, 2], 2, INT16) RETURN count(n)"), Value::Int(0));
    assert_eq!(one(&g, "MATCH (n:N) WHERE n.v = [1, 2] RETURN count(n)"), Value::Int(0));
    let stmt = parse_any("CREATE (:N {vs: [vector([1], 1, INT8)]})").expect("parses");
    let e = run_stmt(&g, &stmt, BTreeMap::new()).expect_err("refused").to_string();
    assert!(e.contains("vector"), "{e}");
    // JSON renders the coordinates.
    assert_eq!(
        engram_cypher::json::to_json(&vector(VectorValue::I16(vec![3, -4]))),
        "[3,-4]"
    );
}

fn refused(g: &Graph, src: &str) -> String {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).expect_err("refused").to_string()
}

#[test]
fn the_set_vector_property_procedures_write_a_float32_vector_as_set_does() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE VECTOR INDEX v FOR (n:Doc) ON n.e");
    run(&g, "CREATE (:Doc {i: 1}), (:Doc {i: 2})");
    // VOID, so it needs no YIELD mid-query: every row passes through.
    let r = run(
        &g,
        "MATCH (d:Doc) CALL db.create.setNodeVectorProperty(d, 'e', [0.1, 0.2, 0.3]) \
         RETURN count(d) AS n",
    );
    assert_eq!(r.rows, vec![vec![Value::Int(2)]]);
    assert_eq!(
        one(&g, "MATCH (d:Doc {i: 1}) RETURN d.e"),
        vector(VectorValue::F32(vec![0.1, 0.2, 0.3]))
    );
    // As the last clause it answers no rows; any VECTOR is taken, as FLOAT32.
    let r = run(
        &g,
        "MATCH (d:Doc {i: 2}) CALL db.create.setNodeVectorProperty(d, 'e', vector([1, 2, 3], 3, INT8))",
    );
    assert!(r.rows.is_empty());
    assert_eq!(
        one(&g, "MATCH (d:Doc {i: 2}) RETURN d.e"),
        vector(VectorValue::F32(vec![1.0, 2.0, 3.0]))
    );
    // The index answers from what the procedure wrote.
    let (hits, plan) = g.vector_query("v", 2, &[0.1, 0.2, 0.3]).expect("query");
    assert_eq!((plan.eligible, hits.len()), (2, 2));
    // The relationship form.
    run(&g, "MATCH (a:Doc {i: 1}), (b:Doc {i: 2}) CREATE (a)-[:R]->(b)");
    run(&g, "MATCH ()-[r:R]->() CALL db.create.setRelationshipVectorProperty(r, 'w', [1.5])");
    assert_eq!(one(&g, "MATCH ()-[r:R]->() RETURN r.w"), vector(VectorValue::F32(vec![1.5])));
    // What it refuses.
    for (src, says) in [
        ("MATCH (d:Doc {i: 1}) CALL db.create.setRelationshipVectorProperty(d, 'w', [1.0])", "takes a relationship"),
        ("MATCH (d:Doc {i: 1}) CALL db.create.setNodeVectorProperty(d, 'e', [])", "at least one coordinate"),
        ("MATCH (d:Doc {i: 1}) CALL db.create.setNodeVectorProperty(d, 'e', [1e40])", "finite FLOAT32"),
        ("MATCH (d:Doc {i: 1}) CALL db.create.setNodeVectorProperty(d, 'e', null)", "is null"),
    ] {
        let e = refused(&g, src);
        assert!(e.contains(says), "{src}: {e}");
    }
}
