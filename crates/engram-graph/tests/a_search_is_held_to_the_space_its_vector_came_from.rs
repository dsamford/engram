//! A vector search is refused where its vector was embedded in another space than the index
//! declares, both named: before the provider is asked where the search says enough, and after it
//! answered where the vector came another way through the statement. Of a vector whose space
//! nobody knows, and over an index that declares none, it answers.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use engram_cypher::{Value, parse_any};
use engram_graph::embed::{EmbedError, Embedded, Embedder};
use engram_graph::{Graph, QueryResult, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Answers in `answers`, and says ahead that it does so in `says`: vectors of one length, whoever
/// is asked.
struct Model {
    answers: &'static str,
    says: Option<&'static str>,
    calls: AtomicUsize,
}

impl Embedder for Model {
    fn embed(&self, texts: &[String], _space: Option<&str>) -> Result<Embedded, EmbedError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Embedded { space: self.answers.into(), vectors: vec![vec![1.0, 0.5]; texts.len()] })
    }

    fn space(&self) -> Option<String> {
        self.says.map(str::to_string)
    }
}

fn install(g: &Graph, name: &str, answers: &'static str, says: Option<&'static str>) -> Arc<Model> {
    let model = Arc::new(Model { answers, says, calls: AtomicUsize::new(0) });
    g.set_embedder(name, Some(model.clone()));
    model
}

fn ask(g: &Graph, src: &str) -> Result<QueryResult, String> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let floats = Value::List(vec![Value::Float(1.0), Value::Float(0.5)].into());
    let params = BTreeMap::from([("q".to_string(), floats), ("other".to_string(), Value::Str("other".into()))]);
    run_stmt(g, &stmt, params).map_err(|e| e.to_string())
}

/// Indexes of nodes and of relationships in space `m@1`, one that declares no space, and a node
/// and a relationship in each; asked by `same` in `m@1`, and by `other` and `quiet` in `n@1`, of
/// which `quiet` doesn't say so ahead.
fn graph() -> (Graph, Arc<Model>, Arc<Model>) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    install(&g, "same", "m@1", Some("m@1"));
    let other = install(&g, "other", "n@1", Some("n@1"));
    let quiet = install(&g, "quiet", "n@1", None);
    for src in [
        "CREATE VECTOR INDEX places FOR (p:Place) ON p.v OPTIONS {indexConfig: {`engram.space`: 'm@1'}}",
        "CREATE VECTOR INDEX roads FOR ()-[r:ROAD]-() ON r.v OPTIONS {indexConfig: {`engram.space`: 'm@1'}}",
        "CREATE VECTOR INDEX plain FOR (p:Plain) ON p.v",
        "CREATE (:Place {v: ai.text.embed('tea', 'same')})-[:ROAD {v: ai.text.embed('tea', 'same')}]->(:Plain {v: [1.0, 0.5]})",
    ] {
        ask(&g, src).unwrap_or_else(|e| panic!("{src}: {e}"));
    }
    (g, other, quiet)
}

/// Each search of a vector index, for the vector `q`.
fn searches(q: &str) -> Vec<String> {
    vec![
        format!("MATCH (p:Place) SEARCH p IN (VECTOR INDEX places FOR {q} LIMIT 1) RETURN p"),
        format!("CALL db.index.vector.queryNodes('places', 1, {q}) YIELD node RETURN node"),
        format!("CALL db.index.vector.queryRelationships('roads', 1, {q}) YIELD relationship RETURN relationship"),
        format!("CALL engram.vector.search('places', 1, {q}) YIELD node RETURN node"),
    ]
}

fn hybrid(q: &str) -> String {
    format!(
        "CALL engram.search.hybrid({{sources: [{{name: 's', vector: {{index: 'places', k: 1, query: {q}}}}}]}}) \
         YIELD node RETURN node"
    )
}

fn names_both(e: &str) -> bool {
    e.contains("holds vectors of space `m@1`") && e.contains("embedded in `n@1`")
}

#[test]
fn a_search_that_says_another_space_ahead_is_refused_and_nothing_is_sent() {
    let (g, other, _) = graph();
    for q in [
        "ai.text.embed('tea', 'other')",
        "ai.text.embed('tea', $other)",
        "ai.text.embed('tea', 'other', {})",
        "ai.text.embed('tea', 'same', {space: 'n@1'})",
    ] {
        for src in searches(q) {
            let said = ask(&g, &src).expect_err("a vector of another space was searched with");
            assert!(names_both(&said), "{src}: {said}");
        }
        assert_eq!(other.calls.load(Ordering::SeqCst), 0, "a text was sent for a search that is refused");
    }
    for src in searches("ai.text.embed('tea', 'same')").into_iter().chain([hybrid("ai.text.embed('tea', 'same')")]) {
        assert_eq!(ask(&g, &src).map(|r| r.rows.len()), Ok(1), "a vector of the index's own space: {src}");
    }
}

#[test]
fn a_vector_is_followed_through_the_statement_that_embedded_it() {
    let (g, _, quiet) = graph();
    let direct = "ai.text.embed('tea', 'quiet')";
    for src in searches(direct).into_iter().chain([hybrid(direct)]) {
        let said = ask(&g, &src).expect_err("a provider's answer in another space was searched with");
        assert!(names_both(&said), "{src}: {said}");
    }
    assert!(quiet.calls.load(Ordering::SeqCst) > 0, "the premise: it is known only once it answered");
    for provider in ["other", "quiet"] {
        for (made, q) in [
            (format!("WITH ai.text.embed('tea', '{provider}') AS q"), "q"),
            (format!("WITH {{q: [ai.text.embed('tea', '{provider}')]}} AS m WITH m.q AS many UNWIND many AS q"), "q"),
            (format!("CALL ai.text.embedBatch(['tea'], '{provider}') YIELD vector"), "vector"),
        ] {
            let src = format!("{made} CALL db.index.vector.queryNodes('places', 1, {q}) YIELD node RETURN node");
            let said = ask(&g, &src).expect_err("a vector handed on lost its space");
            assert!(names_both(&said), "{src}: {said}");
        }
    }
}

/// A parameter, a stored vector and an index without a space.
#[test]
fn where_no_space_is_known_the_search_answers() {
    let (g, _, _) = graph();
    ask(&g, "CREATE (:Note {v: ai.text.embed('tea', 'other')})").expect("stored");
    for src in searches("$q").into_iter().chain([
        "MATCH (n:Note) CALL db.index.vector.queryNodes('places', 1, n.v) YIELD node RETURN node".to_string(),
        "CALL db.index.vector.queryNodes('plain', 1, ai.text.embed('tea', 'other')) YIELD node RETURN node".to_string(),
    ]) {
        assert_eq!(ask(&g, &src).map(|r| r.rows.len()), Ok(1), "{src}");
    }
    // What is written is not held to the index over it.
    ask(&g, "CREATE (:Place {v: ai.text.embed('tea', 'other')})").expect("a vector of another space is stored");
}

/// A provider that says one space and answers in another is not taken at its word.
#[test]
fn an_answer_in_another_space_than_was_said_is_refused() {
    let (g, _, _) = graph();
    install(&g, "false", "n@1", Some("m@1"));
    let said = ask(&g, "RETURN ai.text.embed('tea', 'false')").expect_err("a provider said one space and answered in another");
    assert!(said.contains("answered in space `n@1`, not the `m@1` it says it answers in"), "{said}");
}
