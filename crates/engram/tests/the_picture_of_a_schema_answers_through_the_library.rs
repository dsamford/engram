//! `db.schema.visualization()`, called from a session of the embedded library: a
//! node for each label and a relationship for each way a type runs, each told as
//! an entity of no graph of the database.

use engram::{Database, Options, Row, Session, Value, ValueRef};

fn answer(s: &mut Session, text: &str) -> Vec<Vec<Value>> {
    s.run(text, ())
        .unwrap_or_else(|e| panic!("`{text}`: {e}"))
        .into_result_set()
        .into_rows()
        .map(Row::into_values)
        .collect()
}

#[test]
fn the_picture_of_a_graphs_schema_is_told_by_label_and_by_type() {
    let db = Database::open(Options::in_memory().workers(2)).expect("an in-memory database opens");
    let mut s = db.session().expect("a session");
    answer(&mut s, "CREATE (:Crate {k: 1})-[:ON]->(:Pallet {k: 2})");
    let ways = answer(
        &mut s,
        "CALL db.schema.visualization() YIELD relationships \
         UNWIND relationships AS r RETURN startNode(r).name, type(r), endNode(r).name",
    );
    assert_eq!(ways.len(), 1, "one type runs one way");
    let texts: Vec<Option<&str>> = ways[0].iter().map(Value::as_str).collect();
    assert_eq!(texts, [Some("Crate"), Some("ON"), Some("Pallet")], "from where the type runs to where");

    let nodes = answer(&mut s, "CALL db.schema.visualization() YIELD nodes RETURN nodes");
    let listed = nodes[0][0].view().as_list().expect("a list of nodes");
    let mut labels: Vec<String> = Vec::new();
    for v in listed.iter() {
        let ValueRef::Peer(p) = v else {
            panic!("a made-up node is handed to an application as one of its graph's: {v:?}");
        };
        let node = p.value().as_node().expect("a node");
        labels.extend(node.labels().map(str::to_string));
    }
    assert_eq!(labels, ["Crate", "Pallet"], "a node for each label");
    drop(s);
    db.close().expect("the database closes");
}
