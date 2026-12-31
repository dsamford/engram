//! THE LIBRARY'S FULL-TEXT SEARCH TAKES A PASSAGE OF ANY LENGTH, as
//! `engram.fulltext.search` does, and ranks a short question as
//! `db.index.fulltext.queryNodes`, which takes 1,024 different words, ranks it.

use engram::{Database, Options, Params, ResultSet};

/// Each hit's node and its score's bits, best first.
fn hits(found: &ResultSet) -> Vec<(u64, u64)> {
    found
        .iter()
        .map(|row| {
            let node = row.by_name("node").and_then(|v| v.as_node().map(|n| n.id())).expect("a node");
            let score = row.by_name("score").and_then(|v| v.as_float()).expect("a score");
            (node, score.to_bits())
        })
        .collect()
}

#[test]
fn a_passage_of_more_words_than_neo4js_procedure_takes_is_answered() {
    let db = Database::open(Options::in_memory().workers(2)).expect("an in-memory database opens");
    let mut s = db.session().expect("a session");
    s.run("CREATE FULLTEXT INDEX lids FOR (l:Lid) ON EACH [l.note]", ()).expect("the index");
    s.run("CREATE (:Lid {note: 'w7 tin'}), (:Lid {note: 'tin tin'}), (:Lid {note: 'cork'})", ()).expect("the lids");

    let by_name = s
        .run(
            "CALL db.index.fulltext.queryNodes($index, $query) YIELD node, score RETURN node, score",
            Params::new().with("index", "lids").with("query", "tin w7"),
        )
        .expect("a short question by Neo4j's name")
        .into_result_set();
    let short = s.graph().fulltext_search("lids", "tin w7").expect("a short question by the library");
    assert_eq!(hits(&short).len(), 2, "two lids have a word of it");
    assert_eq!(hits(&short), hits(&by_name), "the library and the procedure rank it apart");

    let passage = (0..3_000).map(|i| format!("w{i}")).collect::<Vec<_>>().join(" ");
    let long = s.graph().fulltext_search("lids", &passage);
    let long = long.unwrap_or_else(|e| panic!("a passage of 3,000 words by the library: {e}"));
    assert_eq!(hits(&long).len(), 1, "one lid has a word of it");
}
