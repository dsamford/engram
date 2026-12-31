#![allow(non_snake_case)]
//! The embedding seam (the remediation plan's D6): `ai.text.embed` and
//! `ai.text.embedBatch` call a provider the SERVER installs by name — the
//! engine performs no I/O — and check what comes back.
//!
//! What the engine is held to:
//!
//! * with no provider installed the functions refuse by name;
//! * an answer is one `VECTOR<FLOAT32>` per text, in the space asked for;
//!   anything else — the wrong count, another space, a non-finite
//!   coordinate, an unavailable provider — is refused with the reason;
//! * the batch form makes ONE provider call and returns one row per text;
//! * a SEARCH `FOR ai.text.embed(…, {space})` over an index of another space
//!   is refused before the provider is called;
//! * end to end: embeddings written with the function are found by a SEARCH
//!   embedding its query the same way.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use engram_cypher::{Value, VectorValue, parse_any};
use engram_graph::embed::{EmbedError, Embedded, Embedder, HashEmbedder};
use engram_graph::{Graph, QueryResult, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str) -> QueryResult {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn refused(g: &Graph, src: &str) -> String {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).expect_err("refused").to_string()
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_embedder("hash", Some(Arc::new(HashEmbedder::new(64))));
    g
}

/// A provider that counts its calls and answers as `HashEmbedder` does.
struct Counting(AtomicUsize, HashEmbedder);

impl Embedder for Counting {
    fn embed(&self, texts: &[String], space: Option<&str>) -> Result<Embedded, EmbedError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        self.1.embed(texts, space)
    }
}

#[test]
fn the_function_answers_a_float32_vector_in_the_space_asked_for() {
    let g = graph();
    let Value::Vector(v) = run(&g, "RETURN ai.text.embed('graph search', 'hash')").rows[0][0].clone() else {
        panic!("a VECTOR")
    };
    let VectorValue::F32(x) = &*v else { panic!("FLOAT32") };
    assert_eq!(x.len(), 64);
    assert!((x.iter().map(|c| c * c).sum::<f32>() - 1.0).abs() < 1e-5, "unit length");
    // The same text, the same vector; the space named, the same answer.
    let again = run(&g, "RETURN ai.text.embed('graph search', 'hash', {space: 'hash-64@1'})").rows[0][0].clone();
    assert_eq!(again, Value::Vector(v));
    assert_eq!(run(&g, "RETURN ai.text.embed(null, 'hash')").rows[0][0], Value::Null);
    for (src, says) in [
        ("RETURN ai.text.embed('x', 'nobody')", "no embedding provider `nobody` is installed"),
        ("RETURN ai.text.embed('x', 'hash', {space: 'bgem3@1'})", "serves `hash-64@1`, not `bgem3@1`"),
        ("RETURN ai.text.embed('x', 'hash', {model: 'm'})", "not a configuration key"),
        ("RETURN ai.text.embed(3, 'hash')", "text must be a string"),
    ] {
        let e = refused(&g, src);
        assert!(e.contains(says), "{src}: {e}");
    }
}

#[test]
fn the_batch_form_makes_one_call_and_answers_one_row_per_text() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let p = Arc::new(Counting(AtomicUsize::new(0), HashEmbedder::new(32)));
    g.set_embedder("c", Some(p.clone()));
    let r = run(
        &g,
        "CALL ai.text.embedBatch(['alpha beta', null, 'gamma'], 'c') YIELD index, resource, vector \
         RETURN index, resource, vector = ai.text.embed(resource, 'c') AS same",
    );
    assert_eq!(
        r.rows,
        vec![
            vec![Value::Int(0), Value::Str("alpha beta".into()), Value::Bool(true)],
            vec![Value::Int(2), Value::Str("gamma".into()), Value::Bool(true)],
        ]
    );
    // One batch call, and what it answered is what each `ai.text.embed` in the
    // RETURN is answered: the statement asks for no text twice.
    assert_eq!(p.0.load(Ordering::SeqCst), 1);
}

/// A provider that answers wrongly in one of several ways.
struct Wrong(&'static str);

impl Embedder for Wrong {
    fn embed(&self, texts: &[String], _space: Option<&str>) -> Result<Embedded, EmbedError> {
        let one = vec![1.0f32, 0.0];
        Ok(match self.0 {
            "right" => Embedded { space: "s@1".into(), vectors: vec![one; texts.len()] },
            "count" => Embedded { space: "s@1".into(), vectors: vec![one; texts.len() + 1] },
            "space" => Embedded { space: "t@1".into(), vectors: vec![one; texts.len()] },
            "nan" => Embedded { space: "s@1".into(), vectors: vec![vec![f32::NAN]; texts.len()] },
            _ => return Err(EmbedError::Unavailable("its circuit is open".into())),
        })
    }
}

#[test]
fn a_wrong_or_absent_answer_is_refused_with_the_reason() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_embedder("w", Some(Arc::new(Wrong("right"))));
    run(&g, "RETURN ai.text.embed('x', 'w', {space: 's@1'})");
    for (kind, says) in [
        ("count", "answered 2 vectors for 1 texts"),
        ("space", "answered in space `t@1`, not the `s@1` asked for"),
        ("nan", "empty or not finite"),
        ("down", "unavailable: its circuit is open"),
    ] {
        g.set_embedder("w", Some(Arc::new(Wrong(kind))));
        let e = refused(&g, "RETURN ai.text.embed('x', 'w', {space: 's@1'})");
        assert!(e.contains(says), "{kind}: {e}");
    }
    g.set_embedder("w", None);
    assert!(refused(&g, "RETURN ai.text.embed('x', 'w')").contains("no embedding provider"));
}

#[test]
fn embeddings_written_with_the_function_are_found_by_a_search_embedding_its_query() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let p = Arc::new(Counting(AtomicUsize::new(0), HashEmbedder::new(64)));
    g.set_embedder("hash", Some(p.clone()));
    run(
        &g,
        "CREATE VECTOR INDEX docs FOR (d:Doc) ON d.emb \
         OPTIONS {indexConfig: {`engram.space`: 'hash-64@1'}}",
    );
    run(
        &g,
        "UNWIND ['graph databases store relationships', 'vector search ranks by similarity', \
                 'tenants are isolated by namespace', 'a backfill resumes from its checkpoint'] AS t \
         CREATE (:Doc {text: t})",
    );
    run(&g, "MATCH (d:Doc) SET d.emb = ai.text.embed(d.text, 'hash', {space: 'hash-64@1'})");
    let r = run(
        &g,
        "MATCH (d:Doc) SEARCH d IN (VECTOR INDEX docs \
           FOR ai.text.embed('vector similarity search', 'hash', {space: 'hash-64@1'}) LIMIT 1) \
         RETURN d.text",
    );
    assert_eq!(r.rows[0][0], Value::Str("vector search ranks by similarity".into()));
    // Another space is refused BEFORE the provider is asked.
    let calls = p.0.load(Ordering::SeqCst);
    let e = refused(
        &g,
        "MATCH (d:Doc) SEARCH d IN (VECTOR INDEX docs \
           FOR ai.text.embed('x', 'hash', {space: 'bgem3@1'}) LIMIT 1) RETURN d",
    );
    assert!(e.contains("not comparable"), "{e}");
    assert_eq!(p.0.load(Ordering::SeqCst), calls, "the provider was not called");
}
