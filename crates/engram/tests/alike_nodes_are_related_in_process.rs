//! `write` of the algorithms that compare nodes, called from a session of the
//! embedded library: the relationships it makes are there for the next statement,
//! and are counted in the statement's summary.

use engram::{Database, Options, Row, Session, Value};

fn answer(s: &mut Session, text: &str) -> Vec<Vec<Value>> {
    s.run(text, ())
        .unwrap_or_else(|e| panic!("`{text}`: {e}"))
        .into_result_set()
        .into_rows()
        .map(Row::into_values)
        .collect()
}

/// Ada and Ben borrowed one book both, and are a year apart.
#[test]
fn alike_and_near_nodes_are_related_and_counted() {
    let db = Database::open(Options::in_memory().workers(2)).expect("an in-memory database opens");
    let mut s = db.session().expect("a session");
    answer(
        &mut s,
        "CREATE (x:Book), (:Reader {name: 'Ada', age: 30})-[:BORROWED]->(x), \
                (:Reader {name: 'Ben', age: 31})-[:BORROWED]->(x)",
    );
    for (call, of, score) in [
        ("engram.algo.nodeSimilarity.write", "nodeLabels: ['Reader', 'Book'], relationshipTypes: ['BORROWED']", 1.0),
        ("engram.algo.knn.write", "nodeLabels: ['Reader'], nodeProperties: 'age', sampleRate: 0.5", 0.5),
    ] {
        let text = format!(
            "CALL {call}({{{of}, writeRelationshipType: 'NEAR', writeProperty: 'by'}}) \
             YIELD relationshipsWritten RETURN relationshipsWritten"
        );
        let result = s.run(text.as_str(), ()).unwrap_or_else(|e| panic!("`{text}`: {e}")).into_result_set();
        let made = result.summary().counters;
        assert_eq!((made.relationships_created, made.properties_set), (2, 2), "{call}: {made:?}");
        let rows = answer(&mut s, "MATCH (a:Reader)-[r:NEAR]->(b) RETURN a.name, b.name, r.by ORDER BY a.name");
        let got: Vec<_> = rows.iter().map(|r| (r[0].as_str(), r[1].as_str(), r[2].as_float())).collect();
        assert_eq!(got, [(Some("Ada"), Some("Ben"), Some(score)), (Some("Ben"), Some("Ada"), Some(score))], "{call}");
        answer(&mut s, "MATCH ()-[r:NEAR]->() DELETE r");
    }
    db.close().expect("the database closes");
}
