//! HOW MANY WORDS A FULL-TEXT QUESTION MAY HAVE, AND THAT A REPEATED ONE
//! COUNTS AS OFTEN AS IT STANDS.
//!
//! `db.index.fulltext.queryNodes` and the SEARCH clause answer a question of
//! 1,024 different words, Lucene's most, and refuse one more by name; a word
//! repeated is one. `engram.fulltext.search` and `engram.search.hybrid` take
//! a passage of any length. The index and the scan it falls back to rank a
//! question that repeats a word alike, to the last bit, and an index scored by
//! term frequency counts the word each time.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const PROCEDURE: &str = "CALL db.index.fulltext.queryNodes('jar_words', $q) YIELD node RETURN node.n AS n";
const SEARCH: &str = "MATCH (j) SEARCH j IN (FULLTEXT INDEX jar_words FOR $q LIMIT 5) RETURN j.n AS n";
const OWN: &str = "CALL engram.fulltext.search('jar_words', $q) YIELD node RETURN node.n AS n";
const HYBRID: &str = "CALL engram.search.hybrid({sources: [{name: 'text', fulltext: {index: 'jar_words', query: $q, k: 5}}], \
                      limit: 5}) YIELD node RETURN node.n AS n";

fn run(g: &Graph, src: &str, q: &str) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::from([("q".to_string(), Value::Str(q.to_string()))]))
}

fn jars(by_frequency: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_bm25_by_default(!by_frequency);
    run(&g, "CREATE FULLTEXT INDEX jar_words FOR (j:Jar) ON EACH [j.label, j.note]", "").expect("the index");
    for (n, label, note) in [
        (1, "plum jam", "plum plum sugar"),
        (2, "quince", "quince and plum, slowly"),
        (3, "pepper", "salt"),
        (4, "plum", "w7"),
    ] {
        run(&g, &format!("CREATE (:Jar {{n: {n}, label: '{label}', note: '{note}'}})"), "").expect("a jar");
    }
    g
}

/// `n` different words, the jar 4's among them.
fn words(n: usize) -> String {
    (0..n).map(|i| format!("w{i}")).collect::<Vec<_>>().join(" ")
}

#[test]
fn neo4js_names_take_1024_different_words_and_engrams_own_take_any_number() {
    for by_frequency in [false, true] {
        let g = jars(by_frequency);
        let four = vec![vec![Value::Int(4)]];
        for src in [PROCEDURE, SEARCH, OWN, HYBRID] {
            let most = run(&g, src, &words(1_024)).unwrap_or_else(|e| panic!("1,024 words by `{src}`: {e}"));
            assert_eq!(most.rows, four, "1,024 words by `{src}`");
            let repeated = format!("{} {}", words(1_024), "W7, ".repeat(3_000));
            let same = run(&g, src, &repeated).unwrap_or_else(|e| panic!("a word repeated is counted again by `{src}`: {e}"));
            assert_eq!(same.rows, four, "a word repeated by `{src}`");
        }
        for (src, names) in [(PROCEDURE, "db.index.fulltext.queryNodes"), (SEARCH, "a FULLTEXT SEARCH")] {
            match run(&g, src, &words(1_025)) {
                Err(RunError::Semantic(why)) => assert!(why.contains(names) && why.contains("1024"), "`{src}`: {why}"),
                other => panic!("1,025 different words are not refused by name by `{src}`: {other:?}"),
            }
        }
        for src in [OWN, HYBRID] {
            let long = run(&g, src, &words(5_000)).unwrap_or_else(|e| panic!("5,000 words by `{src}`: {e}"));
            assert_eq!(long.rows, four, "5,000 words by `{src}`");
        }
    }
}

/// `(n, score)` of each hit, best first.
fn scores(g: &Graph, q: &str) -> Vec<(i64, f64)> {
    let r = run(g, "CALL engram.fulltext.search('jar_words', $q) YIELD node, score RETURN node.n AS n, score", q);
    let rows = r.expect("the search").rows;
    rows.iter()
        .map(|r| match (&r[0], &r[1]) {
            (Value::Int(n), Value::Float(s)) => (*n, *s),
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn a_repeated_word_counts_each_time_by_the_index_and_by_the_scan() {
    let g = jars(false);
    for q in ["plum", "plum plum", "quince plum jam plum quince", "Plum; sugar, plum w7 plum", "nothing here"] {
        g.set_bm25_scoring(true);
        let index = scores(&g, q);
        g.set_bm25_scoring(false);
        let bits = |hits: &[(i64, f64)]| hits.iter().map(|(n, s)| (*n, s.to_bits())).collect::<Vec<_>>();
        assert_eq!(bits(&index), bits(&scores(&g, q)), "the index and the scan rank `{q}` apart");
    }
    g.set_bm25_scoring(true);
    let (one, two) = (scores(&g, "jam"), scores(&g, "jam jam"));
    assert_eq!((one.len(), two[0].1), (1, one[0].1 + one[0].1), "a word asked twice counts twice");

    let g = jars(true);
    let counted = scores(&g, "plum sugar plum");
    assert_eq!(counted, vec![(1, 7.0), (2, 2.0), (4, 2.0)], "three plums twice and one sugar, then one plum twice each");
}
