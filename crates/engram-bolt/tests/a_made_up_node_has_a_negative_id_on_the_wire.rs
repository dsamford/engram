//! A node or relationship in no graph, as `db.schema.visualization()` answers
//! them, goes to a client as the structure any other is, with negative ids and
//! element ids no graph writes: a client that keeps entities by their ids never
//! takes one for a stored one.

use std::collections::BTreeMap;

use engram_bolt::{Decoder, Pack, encode_value};
use engram_cypher::{Value, made_up};

fn told(v: &Value) -> (u8, Vec<Pack>) {
    let mut out = Vec::new();
    encode_value(v, &mut out).unwrap_or_else(|e| panic!("a made-up entity is not told a client: {e:?}"));
    let mut d = Decoder::new(&out);
    let Pack::Struct { tag, fields } = d.decode().expect("decodes") else {
        panic!("a made-up entity is sent as no structure");
    };
    assert!(d.done(), "whole input consumed");
    (tag, fields)
}

fn negative(p: &Pack) -> i64 {
    match p {
        Pack::Value(Value::Int(i)) if *i < 0 => *i,
        other => panic!("a made-up entity's id is told as {other:?}"),
    }
}

fn text(t: String) -> Pack {
    Pack::Value(Value::Str(t))
}

#[test]
fn a_made_up_node_and_relationship_are_told_by_negative_ids() {
    let (a, b) = (made_up::id(&["node", "Boat"], 0), made_up::id(&["node", "Quay"], 0));
    let (tag, fields) = told(&made_up::node(a, "Boat", BTreeMap::new()));
    assert_eq!((tag, fields.len()), (0x4E, 4), "a node: its id, labels, properties and element id");
    let boat = negative(&fields[0]);
    assert_eq!(fields[3], text(format!("n:{boat}")), "its element id");

    let (tag, fields) = told(&made_up::relationship(made_up::id(&["r"], 0), a, b, "MOORED", BTreeMap::new()));
    assert_eq!((tag, fields.len()), (0x52, 8), "a relationship: three ids, type, properties and three element ids");
    let (r, src, dst) = (negative(&fields[0]), negative(&fields[1]), negative(&fields[2]));
    assert_eq!(src, boat, "it starts at the node it was made from");
    assert_eq!(
        fields[5..],
        [text(format!("r:{r}")), text(format!("n:{src}")), text(format!("n:{dst}"))],
        "its element ids"
    );
}

/// An entity of another namespace is told by its own id, and names that
/// namespace.
#[test]
fn an_entity_of_another_namespace_is_told_as_it_was() {
    let node = Value::Node { id: 7, labels: vec!["Boat".into()], props: BTreeMap::new() };
    let (_, fields) = told(&Value::Peer { realm: 1, ns: 5, value: Box::new(node) });
    assert_eq!(fields[0], Pack::Value(Value::Int(7)));
    assert_eq!(fields[3], text("n:5:7".into()));
}
