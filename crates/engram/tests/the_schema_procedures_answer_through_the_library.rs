//! `db.schema.nodeTypeProperties()` and `db.schema.relTypeProperties()`, called
//! from a session of the embedded library: a row for each property of each set
//! of labels and of each type. The other procedures are called name by name in
//! `every_procedure_answers_through_the_library.rs`.

use engram::{Database, Options, Row, Session, Value};

fn answer(s: &mut Session, text: &str) -> Vec<Vec<Value>> {
    s.run(text, ())
        .unwrap_or_else(|e| panic!("`{text}`: {e}"))
        .into_result_set()
        .into_rows()
        .map(Row::into_values)
        .collect()
}

/// The first two columns as text, and the last as a yes or a no.
fn told(rows: &[Vec<Value>]) -> Vec<(Option<&str>, Option<&str>, Option<bool>)> {
    rows.iter().map(|r| (r[0].as_str(), r[1].as_str(), r[2].as_bool())).collect()
}

#[test]
fn the_properties_of_a_graph_are_told_by_labels_and_by_type() {
    let db = Database::open(Options::in_memory().workers(2)).expect("an in-memory database opens");
    let mut s = db.session().expect("a session");
    answer(&mut s, "CREATE (a:Crate {k: 1, note: 'x'}), (b:Crate {k: 2}), (a)-[:ON {row: 1}]->(b)");
    let nodes = answer(
        &mut s,
        "CALL db.schema.nodeTypeProperties() YIELD nodeType, propertyName, mandatory \
         RETURN nodeType, propertyName, mandatory",
    );
    assert_eq!(
        told(&nodes),
        [(Some(":`Crate`"), Some("k"), Some(true)), (Some(":`Crate`"), Some("note"), Some(false))],
        "the nodes' properties"
    );
    let rels = answer(
        &mut s,
        "CALL db.schema.relTypeProperties() YIELD relType, propertyName, mandatory \
         RETURN relType, propertyName, mandatory",
    );
    assert_eq!(told(&rels), [(Some(":`ON`"), Some("row"), Some(true))], "the relationships' properties");
    db.close().expect("the database closes");
}
