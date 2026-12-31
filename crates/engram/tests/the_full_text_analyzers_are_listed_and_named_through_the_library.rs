//! THE ANALYZERS ARE LISTED, and every name in the list is one an index takes and a question takes.

use engram::{Database, Options};

#[test]
fn every_analyzer_listed_can_be_named_by_an_index_and_by_a_question() {
    let db = Database::open(Options::in_memory().workers(2)).expect("an in-memory database opens");
    let mut s = db.session().expect("a session");
    s.run("CREATE (:Page {text: 'lantern'})", ()).expect("a page");
    let listed = s
        .run("CALL db.index.fulltext.listAvailableAnalyzers()", ())
        .expect("the list")
        .into_result_set();
    let mut names = Vec::new();
    for row in listed.iter() {
        let text = |column: &str| row.by_name(column).and_then(|v| v.as_str()).expect("a text").to_string();
        assert!(!text("description").is_empty());
        let stopwords = row.by_name("stopwords").and_then(|v| v.as_list()).expect("a list");
        let name = text("analyzer");
        let passes_over = matches!(name.as_str(), "english" | "standard" | "stop");
        assert_eq!(stopwords.len(), if passes_over { 33 } else { 0 }, "{name}");
        names.push(name);
    }
    assert_eq!(names.len(), 8, "{names:?}");
    assert!(names.iter().any(|n| n == "standard-no-stop-words"), "{names:?}");
    for (i, name) in names.iter().enumerate() {
        s.run(
            &format!("CREATE FULLTEXT INDEX i{i} FOR (n:Page) ON EACH [n.text] OPTIONS {{indexConfig: {{`fulltext.analyzer`: '{name}'}}}}"),
            (),
        )
        .unwrap_or_else(|e| panic!("an index by {name}: {e}"));
        let found = s
            .run(
                &format!("CALL db.index.fulltext.queryNodes('i{i}', 'lantern', {{analyzer: '{name}'}}) YIELD node RETURN node"),
                (),
            )
            .unwrap_or_else(|e| panic!("a question by {name}: {e}"))
            .into_result_set();
        assert_eq!(found.iter().count(), 1, "a question by {name}");
    }
    db.close().expect("the database closes");
}
