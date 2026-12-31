//! A full-text question under Neo4j's names, `db.index.fulltext.queryNodes` and SEARCH, is read in the query language:
//! AND, OR, NOT, `+`, `-`, parentheses, fields, boosts, phrases and `lat*`. The index and the scan find the same
//! documents, in the same order and with the same scores, to the last bit. A question of nothing but words, as it is or
//! with its signs escaped, is answered as plain words are.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const PROCEDURE: &str = "CALL db.index.fulltext.queryNodes('page_words', $q) YIELD node, score RETURN node.n AS n, score";
const SEARCH: &str = "MATCH (p) SEARCH p IN (FULLTEXT INDEX page_words FOR $q LIMIT 100) SCORE AS score RETURN p.n AS n, score";
const OWN: &str = "CALL engram.fulltext.search('page_words', $q) YIELD node, score RETURN node.n AS n, score";

/// What each finds, `n` with the bits of its score, best first.
type Found = Vec<(i64, u64)>;

fn try_find(g: &Graph, src: &str, q: &str) -> Result<Found, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let rows = run_stmt(g, &stmt, BTreeMap::from([("q".to_string(), Value::Str(q.to_string()))]))?.rows;
    Ok(rows
        .iter()
        .map(|r| match r[..] {
            [Value::Int(n), Value::Float(s)] => (n, s.to_bits()),
            _ => panic!("{r:?}"),
        })
        .collect())
}

fn find(g: &Graph, src: &str, q: &str) -> Found {
    try_find(g, src, q).unwrap_or_else(|e| panic!("`{q}` by `{src}`: {e}"))
}

fn run(g: &Graph, src: &str) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("`{src}`: {e}"));
}

fn sorted(found: &Found) -> Vec<i64> {
    let mut ns: Vec<i64> = found.iter().map(|(n, _)| *n).collect();
    ns.sort_unstable();
    ns
}

fn pages(by_frequency: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_bm25_by_default(!by_frequency);
    run(&g, "CREATE FULLTEXT INDEX page_words FOR (p:Page) ON EACH [p.title, p.body]");
    for page in [
        "{n: 1, title: 'Rust storage engine', body: 'a storage engine written in Rust'}",
        "{n: 2, title: 'Graph notes', body: 'rust never sleeps, the engine of storage'}",
        "{n: 3, title: 'Storage', body: 'lattice and later'}",
        "{n: 4, title: 'Latte', body: 'rust'}",
        "{n: 5, title: 'Plain'}",
        "{n: 6, title: 'engine engine', body: 'storage storage engine'}",
    ] {
        run(&g, &format!("CREATE (:Page {page})"));
    }
    g
}

const QUESTIONS: &[(&str, &[i64])] = &[
    ("rust AND engine", &[1, 2]),
    ("rust && engine", &[1, 2]),
    ("+rust +engine", &[1, 2]),
    ("rust NOT engine", &[4]),
    ("+storage -rust", &[3, 6]),
    ("latte OR plain AND nowhere", &[]),
    ("latte OR sleeps", &[2, 4]),
    ("(rust OR lattice) AND storage", &[1, 2, 3]),
    ("rust AND (storage NOT engine)", &[]),
    ("$ AND rust", &[1, 2, 4]),
    // NOTHING BUT WHAT IS NOT WANTED ASKS FOR NOTHING, and never for everything else.
    ("NOT rust", &[]),
    ("-rust -engine", &[]),
    ("(NOT rust)", &[]),
    // Looked at for the word the other one leaves out, and still not asked for.
    ("(NOT rust) (NOT latte)", &[]),
    ("latte (NOT rust)", &[4]),
    ("*:* NOT rust", &[3, 5, 6]),
    ("*:*", &[1, 2, 3, 4, 5, 6]),
    // Words one after another, in one field.
    ("\"storage engine\"", &[1, 6]),
    ("\"engine storage\"", &[]),
    ("\"storage storage engine\"", &[6]),
    ("\"Storage, ENGINE\" AND rust", &[1]),
    ("rust -\"storage engine\"", &[2, 4]),
    ("body:\"rust never\"", &[2]),
    // Fields.
    ("title:storage", &[1, 3]),
    ("title:(rust OR graph)", &[1, 2]),
    ("body:rust AND title:latte", &[4]),
    // A field the index does not have, whether the nodes have such a property or not.
    ("nosuch:rust", &[]),
    ("n:rust", &[]),
    ("nosuch:rust OR latte", &[4]),
    ("rust NOT nosuch:rust", &[1, 2, 4]),
    ("nosuch:*", &[]),
    // Beginnings.
    ("lat*", &[3, 4]),
    ("LAT*", &[3, 4]),
    ("title:lat*", &[4]),
    ("stor* NOT rust", &[3, 6]),
    ("body:*", &[1, 2, 3, 4, 6]),
    // A boost of nothing still finds.
    ("sleeps^0", &[2]),
    ("rust^0 AND latte^2.5", &[4]),
    ("\"rust\" plain", &[1, 2, 4, 5]),
];

fn by_index_and_by_scan(g: &Graph, src: &str, q: &str) -> Found {
    g.set_bm25_scoring(true);
    let index = find(g, src, q);
    g.set_bm25_scoring(false);
    let scan = find(g, src, q);
    g.set_bm25_scoring(true);
    assert_eq!(index, scan, "the index and the scan answer `{q}` apart");
    index
}

#[test]
fn each_question_finds_its_documents_by_the_index_and_by_the_scan() {
    let g = pages(false);
    for &(q, want) in QUESTIONS {
        let found = by_index_and_by_scan(&g, PROCEDURE, q);
        assert_eq!(sorted(&found), want, "`{q}` found other pages");
        assert_eq!(find(&g, SEARCH, q), found, "SEARCH and the procedure answer `{q}` apart");
        let best: Found = found.iter().take(1).copied().collect();
        let top = "CALL db.index.fulltext.queryNodes('page_words', $q, {limit: 1}) YIELD node, score RETURN node.n AS n, score";
        assert_eq!(find(&g, top, q), best, "the best one of `{q}`");
    }
}

/// THE SAME QUESTIONS OF RELATIONSHIPS THAT HOLD THE SAME TEXTS, by the procedure and by SEARCH: a relationship without a
/// word is no document, and is not found by `*:*` either.
#[test]
fn each_question_finds_its_relationships_as_it_finds_nodes() {
    const JOINS: &str = "CALL db.index.fulltext.queryRelationships('link_words', $q) YIELD relationship, score \
                         RETURN relationship.n AS n, score";
    const SEARCH_LINKS: &str = "MATCH ()-[l:JOINS]->() SEARCH l IN (FULLTEXT INDEX link_words FOR $q LIMIT 100) SCORE AS score \
                                RETURN l.n AS n, score";
    let g = pages(false);
    run(&g, "CREATE FULLTEXT INDEX link_words FOR ()-[l:JOINS]-() ON EACH [l.title, l.body]");
    run(&g, "MATCH (p:Page) CREATE (p)-[:JOINS {n: p.n, title: p.title, body: p.body}]->(p)");
    run(&g, "MATCH (p:Page {n: 1}) CREATE (p)-[:JOINS {n: 90}]->(p)");
    for &(q, want) in QUESTIONS {
        let found = by_index_and_by_scan(&g, JOINS, q);
        assert_eq!(sorted(&found), want, "`{q}` found other relationships");
        assert_eq!(find(&g, SEARCH_LINKS, q), found, "SEARCH and the procedure answer `{q}` apart");
    }
    assert_eq!(by_index_and_by_scan(&g, JOINS, r"rust\-storage"), find(&g, JOINS, "rust storage"));
    let long = (0..1_025).map(|i| format!("w{i}")).collect::<Vec<_>>();
    for q in [long.join(" "), long.join(" OR ")] {
        for src in [JOINS, SEARCH_LINKS] {
            let refused = try_find(&g, src, &q);
            assert!(matches!(&refused, Err(RunError::Semantic(why)) if why.contains("at most 1024")), "`{src}`: {refused:?}");
        }
    }
}

/// The score is what decides the order, and a boost moves it.
#[test]
fn a_boost_multiplies_and_a_clause_that_need_not_hold_adds() {
    let g = pages(false);
    let score = |q: &str, n: i64| {
        let found = find(&g, PROCEDURE, q);
        found.iter().find(|(m, _)| *m == n).map(|(_, bits)| f64::from_bits(*bits)).unwrap_or_else(|| panic!("`{q}`: no {n}"))
    };
    assert_eq!(score("title:storage^2", 3), 2.0 * score("+title:storage", 3));
    assert!(score("+rust engine", 1) > score("+rust", 1), "`engine` adds nothing to a page that has it");
    assert_eq!(score("+rust engine", 4), score("+rust", 4), "`engine` adds to a page that lacks it");
    assert_eq!((score("*:*", 5), score("title:*", 5), score("lat*", 3)), (1.0, 1.0, 1.0));
    assert!(score("\"storage engine\"", 6) > 0.0);
}

/// PLAIN WORDS ARE ANSWERED AS THEY WERE, and so are words whose signs are escaped: the same scores, to the last bit.
#[test]
fn an_escaped_question_is_answered_as_its_words_to_the_last_bit() {
    let g = pages(false);
    for (plain, escaped) in [
        ("rust storage", r"rust\ storage"),
        ("rust lang engine", r"rust\-lang \(engine\)"),
        ("engine rust engine storage", r"engine\: rust engine\/storage"),
        ("and rust not engine", r"\AND rust \NOT engine"),
        ("storage engine latte", "(storage) \"engine\" - latte"),
    ] {
        let words = by_index_and_by_scan(&g, PROCEDURE, plain);
        assert!(!words.is_empty(), "`{plain}` finds nothing, and shows nothing");
        assert_eq!(find(&g, OWN, plain), words, "`{plain}` under two names");
        assert_eq!(by_index_and_by_scan(&g, PROCEDURE, escaped), words, "`{escaped}` is not answered as `{plain}`");
    }
}

/// engram's own procedure reads words, and so does an index scored by term frequency.
#[test]
fn whoever_reads_plain_words_goes_on_reading_them() {
    let g = pages(false);
    assert_eq!(find(&g, OWN, "rust NOT (engine)"), find(&g, OWN, "rust not engine"));
    assert_eq!(sorted(&find(&g, OWN, "rust NOT (engine)")), [1, 2, 4, 6]);
    let g = pages(true);
    assert_eq!(find(&g, PROCEDURE, "rust NOT (engine)"), find(&g, PROCEDURE, "rust not engine"));
    assert_eq!(sorted(&find(&g, PROCEDURE, "rust NOT (engine)")), [1, 2, 4, 6]);
}

/// THE SWITCH that has Neo4j's names read plain words: every question is answered as engram's own procedure answers it,
/// of the graph as it is and as it stood, and is held to its number of words.
#[test]
fn switched_off_every_name_reads_plain_words() {
    let g = pages(false);
    let point = g.commit_point();
    g.set_fulltext_query_language(false);
    let view = g.view_at_point(point).expect("the point is held");
    for g in [&g, &view] {
        for q in ["rust NOT (engine)", "C++ (beta rust", "\"storage engine\"", "title:rust", "-rust", "who wrote rust?", "*:*"] {
            let words = find(g, OWN, q);
            assert_eq!(find(g, PROCEDURE, q), words, "`{q}`");
            assert_eq!(find(g, SEARCH, q), words, "`{q}` by SEARCH");
        }
        assert_eq!(sorted(&find(g, PROCEDURE, "-rust")), [1, 2, 4]);
        let long = (0..1_025).map(|i| format!("w{i}")).collect::<Vec<_>>().join(" + ");
        assert!(matches!(try_find(g, PROCEDURE, &long), Err(RunError::Semantic(why)) if why.contains("at most 1024")));
    }
    g.set_fulltext_query_language(true);
    assert!(find(&g, PROCEDURE, "-rust").is_empty(), "switched on again, it reads the language");
}

/// An index that is carried on over writes answers as the scan, a phrase from the text as it now is; and a transaction
/// finds what it has itself written, and nobody else does.
#[test]
fn a_question_is_answered_over_what_was_written_since() {
    let g = pages(false);
    find(&g, PROCEDURE, "\"storage engine\"");
    run(&g, "MATCH (p:Page {n: 4}) SET p.body = 'the storage engine'");
    run(&g, "MATCH (p:Page {n: 1}) DELETE p");
    run(&g, "MATCH (p:Page {n: 6}) SET p.body = 'engine storage'");
    assert_eq!(sorted(&by_index_and_by_scan(&g, PROCEDURE, "\"storage engine\"")), [4]);
    assert_eq!(sorted(&by_index_and_by_scan(&g, PROCEDURE, "stor* AND eng*")), [2, 4, 6]);

    let (txn, within) = g.with_autocommit_txn(g.open_txn(), || {
        run(&g, "CREATE (:Page {n: 7, title: 'a new storage engine'})");
        run(&g, "MATCH (p:Page {n: 4}) SET p.body = 'tea'");
        find(&g, PROCEDURE, "\"storage engine\"")
    });
    g.rollback_owned(txn);
    assert_eq!(sorted(&within), [7], "a transaction does not find what it wrote");
    assert_eq!(sorted(&find(&g, PROCEDURE, "\"storage engine\"")), [4], "what was rolled back is found");
}

#[test]
fn what_is_no_question_is_refused_at_its_place_and_nothing_is_told() {
    let g = pages(false);
    for (q, says) in [
        ("secret AND", "character 11"),
        ("(secret", "character 1:"),
        ("title:secret:x", "character 13"),
        ("secret /x/", "regular expressions are not supported"),
        ("sec?et", "`?` in a word"),
        ("*secret", "`*` before"),
        ("secret~", "`~` after a word"),
        ("\"secret rust\"~2", "a phrase is found word after word"),
        ("[secret TO z]", "a range of words"),
        ("nosuch:sec?et", "`?` in a word"),
    ] {
        for (src, name) in [(PROCEDURE, "db.index.fulltext.queryNodes"), (SEARCH, "a FULLTEXT SEARCH")] {
            match try_find(&g, src, q) {
                Err(RunError::Semantic(why)) => {
                    assert!(why.contains(says) && why.contains(name), "`{q}`: {why}");
                    for told in ["secret", "title", "body", "nosuch"] {
                        assert!(!why.contains(told), "`{q}`: the refusal tells `{told}`: {why}");
                    }
                }
                other => panic!("`{q}` by `{src}`: {other:?}"),
            }
        }
    }
}

/// 1,024 DIFFERENT WORDS, counted as they are read: an AND is none, a word repeated is one, and the one too many ends the
/// reading before what stands after it.
#[test]
fn a_question_of_too_many_words_is_refused_as_it_is_read() {
    let g = pages(false);
    let all = |n: usize| (0..n).map(|i| format!("w{i}")).collect::<Vec<_>>().join(" OR ");
    for src in [PROCEDURE, SEARCH] {
        let most = format!("{} OR W7 OR latte*", all(1_023));
        assert_eq!(sorted(&find(&g, src, &most)), [4], "1,024 different words by `{src}`");
        for long in [format!("{} OR latte*", all(1_024)), format!("{} OR (", all(1_025))] {
            match try_find(&g, src, &long) {
                Err(RunError::Semantic(why)) => assert!(why.contains("at most 1024 different words"), "`{src}`: {why}"),
                other => panic!("1,025 different words by `{src}`: {other:?}"),
            }
        }
    }
}
