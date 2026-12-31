//! A FULL-TEXT INDEX OVER RELATIONSHIPS IS DECLARED AND ASKED THROUGH THE
//! LIBRARY, by the statements Neo4j has for it, and hands back relationships.

use engram::{Database, Options, Params};

#[test]
fn a_relationship_is_found_by_a_word_of_its_note() {
    let db = Database::open(Options::in_memory().workers(2)).expect("an in-memory database opens");
    let mut s = db.session().expect("a session");
    s.run("CREATE FULLTEXT INDEX notes FOR ()-[r:SENT|LENT]-() ON EACH [r.note]", ()).expect("the index");
    s.run(
        "CREATE (a:Depot), (b:Depot), (a)-[:SENT {k: 1, note: 'late parcel'}]->(b), \
         (b)-[:LENT {k: 2, note: 'late, late'}]->(a), (a)-[:OWED {k: 3, note: 'late'}]->(b)",
        (),
    )
    .expect("the relationships");
    let found = s
        .run(
            "CALL db.index.fulltext.queryRelationships($index, $query) YIELD relationship, score \
             RETURN relationship, score",
            Params::new().with("index", "notes").with("query", "late"),
        )
        .expect("the question")
        .into_result_set();
    let types: Vec<String> = found
        .iter()
        .map(|row| {
            assert!(row.by_name("score").and_then(|v| v.as_float()).is_some_and(|score| score > 0.0));
            let hit = row.by_name("relationship").and_then(|v| v.as_relationship()).expect("a relationship");
            hit.rel_type().to_string()
        })
        .collect();
    assert_eq!(types, ["LENT", "SENT"], "both words of two before one of two, and no type the index doesn't cover");
    db.close().expect("the database closes");
}
