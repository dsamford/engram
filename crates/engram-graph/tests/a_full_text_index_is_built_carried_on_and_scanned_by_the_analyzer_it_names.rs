//! A FULL-TEXT INDEX GOES BY THE ANALYZER IT NAMES, over nodes and over relationships: at its build, as it is carried on
//! from the logs, in the scan that answers where it can't, under a transaction's own writes, in a transaction's view of
//! its snapshot, and after a restart. A question may name another for its own text, and nothing else changes by it.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, IndexDef, RunError, run_stmt, set_index_build_race_hook_for_test};
use engram_key::{Namespace, Realm};
use engram_store::Store;
use engram_store::fulltext::analyzers::Analyzer;

fn asked(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params).map(|r| r.rows)
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    asked(g, src, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn open(store: &Store) -> Graph {
    Graph::new(store.clone(), Realm(1), Namespace(1))
}

const TEXTS: [&str; 8] = [
    "Running with the red foxes",
    "The red fox don't run",
    "lord of rings",
    "lord rings",
    "lord in rings",
    "Red Fox",
    "route66, late",
    "the of and",
];

const NODES: &str = "CALL db.index.fulltext.queryNodes('pages', $q, $options) YIELD node, score RETURN node.k AS k, score";
const RELS: &str = "CALL db.index.fulltext.queryRelationships('notes', $q, $options) YIELD relationship, score \
                    RETURN relationship.k AS k, score";

/// `(k, score bits)` of every hit of `q`, as the procedure `call` finds them.
fn hits(g: &Graph, call: &str, q: &str, analyzer: Option<&str>) -> Result<Vec<(i64, u64)>, RunError> {
    let options = analyzer.map(|a| ("analyzer".to_string(), Value::Str(a.into())));
    let params = [("q", Value::Str(q.into())), ("options", Value::Map(options.into_iter().collect()))];
    let rows = asked(g, call, params.into_iter().map(|(k, v)| (k.to_string(), v)).collect())?;
    Ok(rows
        .iter()
        .map(|row| match row.as_slice() {
            [Value::Int(k), Value::Float(score)] => (*k, score.to_bits()),
            other => panic!("{other:?}"),
        })
        .collect())
}

/// The `k` of every hit, in order of `k`.
fn found(g: &Graph, call: &str, q: &str, analyzer: Option<&str>) -> Vec<i64> {
    let hits = hits(g, call, q, analyzer).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    let mut ks: Vec<i64> = hits.into_iter().map(|(k, _)| k).collect();
    ks.sort_unstable();
    ks
}

fn page(g: &Graph, k: usize, text: &str) {
    let params = [("k".to_string(), Value::Int(k as i64)), ("text".to_string(), Value::Str(text.into()))];
    asked(g, "CREATE (a:Page {k: $k, text: $text})-[:NOTED {k: $k, text: $text}]->(a)", params.into_iter().collect())
        .expect("a page");
}

fn declare(g: &Graph, analyzer: &str) {
    let options = format!("OPTIONS {{indexConfig: {{`fulltext.analyzer`: '{analyzer}'}}}}");
    run(g, &format!("CREATE FULLTEXT INDEX pages FOR (n:Page) ON EACH [n.text] {options}"));
    run(g, &format!("CREATE FULLTEXT INDEX notes FOR ()-[r:NOTED]-() ON EACH [r.text] {options}"));
}

/// An analyzer, and what each question finds by it.
type Row = (&'static str, &'static [(&'static str, &'static [i64])]);

const TABLE: [Row; 7] = [
    ("english", &[
        ("runs", &[0, 1]),
        ("fox", &[0, 1, 5]),
        ("the", &[]),
        ("run AND foxes", &[0, 1]),
        ("ru*", &[0, 1]),
        ("\"lord rings\"", &[3]),
        ("\"lord of rings\"", &[2, 4]),
        ("\"the lord of\"", &[2, 3, 4]),
    ]),
    ("standard", &[
        ("running", &[0]),
        ("runs", &[]),
        ("the", &[]),
        ("don", &[]),
        ("don't", &[1]),
        ("route66", &[6]),
        ("\"lord of rings\"", &[2, 4]),
    ]),
    ("standard-no-stop-words", &[("the", &[0, 1, 7]), ("don", &[1]), ("fox", &[1, 5]), ("\"lord of rings\"", &[2])]),
    ("stop", &[("route", &[6]), ("route66", &[6]), ("the", &[]), ("\"lord of rings\"", &[2, 4])]),
    ("simple", &[("route", &[6]), ("the", &[0, 1, 7]), ("\"lord of rings\"", &[2])]),
    ("whitespace", &[
        ("Red", &[5]),
        ("red", &[0, 1]),
        ("route66,", &[6]),
        ("route66", &[]),
        ("R*", &[0, 5]),
        ("late", &[6]),
    ]),
    ("keyword", &[("Red Fox", &[]), ("\"Red Fox\"", &[5]), ("Red\\ Fox", &[5]), ("Red*", &[5]), ("\"red fox\"", &[])]),
];

/// The table holds for `g`, and by its index, by its scan and by a build over the same store, scores to the last bit.
fn finds_what_the_table_says(store: &Store, g: &Graph, row: &Row, after: &str) {
    let fresh = open(store);
    let (analyzer, questions) = row;
    for call in [NODES, RELS] {
        for (q, ks) in *questions {
            assert_eq!(found(g, call, q, None), *ks, "after {after} `{q}` by {analyzer} finds others: {call}");
            let of = |g: &Graph| hits(g, call, q, None).expect("answered");
            let carried = of(g);
            assert_eq!(carried, of(&fresh), "after {after} `{q}` by {analyzer} is answered otherwise than by a build anew");
            g.set_bm25_scoring(false);
            let scanned = of(g);
            g.set_bm25_scoring(true);
            assert_eq!(carried, scanned, "after {after} `{q}` by {analyzer} is answered otherwise than by a scan");
        }
    }
}

#[test]
fn an_index_is_built_carried_on_and_scanned_by_its_analyzer() {
    for row in &TABLE {
        let store = Store::new();
        let g = open(&store);
        declare(&g, row.0);
        // The build reads the first three, and each of the others is carried on from the log.
        TEXTS[..3].iter().enumerate().for_each(|(k, text)| page(&g, k, text));
        let _ = (found(&g, NODES, "lord", None), found(&g, RELS, "lord", None));
        for (k, text) in TEXTS.iter().enumerate().skip(3) {
            page(&g, k, text);
            let _ = (found(&g, NODES, "lord", None), found(&g, RELS, "lord", None));
        }
        let pending = |g: &Graph| {
            let (nodes, rels) = (g.fulltext_index_stats("pages"), g.relationship_fulltext_index_stats("notes"));
            (nodes.expect("built").pending, rels.expect("built").pending)
        };
        assert!(pending(&g).0 > 0 && pending(&g).1 > 0, "{}: built anew and not carried on: {:?}", row.0, pending(&g));
        finds_what_the_table_says(&store, &g, row, "five pages carried on");

        // The transaction's own, which nobody else finds.
        let before = found(&g, NODES, "Lanterns", None);
        assert!(before.is_empty());
        let txn = g.open_txn();
        let (txn, ()) = g.with_txn(txn, || {
            page(&g, 50, "Lanterns");
            for call in [NODES, RELS] {
                assert_eq!(found(&g, call, "Lanterns", None), [50], "{}: a transaction misses its own page", row.0);
                let singular = if row.0 == "english" { vec![50] } else { vec![] };
                assert_eq!(found(&g, call, "Lantern", None), singular, "{}: its own page is read otherwise: {call}", row.0);
            }
        });
        g.rollback_owned(txn);
        assert!(found(&g, NODES, "Lanterns", None).is_empty(), "a page of a transaction that ended is found");

        // A restart, and a warm that builds it before it is asked.
        let reopened = open(&store);
        let _ = reopened.warm();
        assert!(reopened.fulltext_index_stats("pages").is_some() && reopened.relationship_fulltext_index_stats("notes").is_some());
        finds_what_the_table_says(&store, &reopened, row, "a restart");
        let named = Analyzer::named(row.0).expect("an analyzer");
        for index in ["pages", "notes"] {
            let def = reopened.index_def(index).expect("reads").expect("kept");
            assert!(matches!(&def, IndexDef::Fulltext { analyzer, .. } if *analyzer == named), "{def:?}");
        }
        let shown = if row.0 == "standard-no-stop-words" { "engram-alnum-lowercase" } else { row.0 };
        let listed = run(
            &reopened,
            "SHOW FULLTEXT INDEXES YIELD name, options RETURN options.indexConfig['fulltext.analyzer'] AS analyzer",
        );
        assert_eq!(listed, [[Value::Str(shown.into())], [Value::Str(shown.into())]], "the listing names another");
    }
}

/// THE QUESTION'S OWN: its text is read by the analyzer it names, and the documents' words are the index's.
#[test]
fn a_question_names_an_analyzer_for_its_own_text() {
    let store = Store::new();
    let g = open(&store);
    declare(&g, "standard-no-stop-words");
    TEXTS.iter().enumerate().for_each(|(k, text)| page(&g, k, text));
    let table: [(&str, Option<&str>, &[i64]); 8] = [
        ("foxes", None, &[0]),
        ("foxes", Some("english"), &[1, 5]),
        ("the fox", None, &[0, 1, 5, 7]),
        ("the fox", Some("standard"), &[1, 5]),
        ("\"the fox\"", Some("standard"), &[1, 5]),
        ("\"the fox\"", None, &[]),
        ("Red", Some("whitespace"), &[]),
        ("Red", Some("engram-alnum-lowercase"), &[0, 1, 5]),
    ];
    for scoring in [true, false] {
        g.set_bm25_scoring(scoring);
        for call in [NODES, RELS] {
            for (q, analyzer, ks) in table {
                assert_eq!(found(&g, call, q, analyzer), ks, "`{q}` by {analyzer:?} finds others: {call}");
            }
        }
    }
    g.set_bm25_scoring(true);
    let why = |options: &str| {
        let src = format!("CALL db.index.fulltext.queryNodes('pages', 'fox', {options}) YIELD node RETURN node");
        asked(&g, &src, BTreeMap::new()).expect_err("refused").to_string()
    };
    let said = why("{analyzer: 'french'}");
    assert!(said.contains("`french`") && said.contains("english, engram-alnum-lowercase, keyword"), "{said}");
    assert!(why("{analyzer: 3}").contains("must be the name of an analyzer"));
}

/// A VIEW OF A TRANSACTION'S SNAPSHOT takes its graph's index, and reads what changed since by that index's analyzer.
#[test]
fn a_transactions_view_goes_by_the_analyzer_of_its_graphs_index() {
    let g = Arc::new(open(&Store::new()));
    declare(&g, "english");
    TEXTS.iter().enumerate().for_each(|(k, text)| page(&g, k, text));
    let asks = [(NODES, "fox"), (RELS, "fox"), (NODES, "lanterns"), (RELS, "lanterns"), (NODES, "\"lord of rings\"")];
    let read = |g: &Graph| asks.map(|(call, q)| found(g, call, q, None));
    let stood = read(&g);
    assert_eq!(stood, [vec![0, 1, 5], vec![0, 1, 5], vec![], vec![], vec![2, 4]], "the fixture");
    let (txn, at) = g.open_txn_at();
    // The first page is read again as the snapshot has it. The default would make `foxes` of it, which `fox` misses.
    run(&g, "MATCH (p:Page {k: 0})-[r:NOTED]->(p) SET p.text = 'Lanterns', r.text = 'Lanterns'");
    page(&g, 60, "Lanterns");
    // The graph is asked first: it carries its indexes past the snapshot, and lets go of the logs behind them but for
    // what the transaction's view has yet to read.
    read(&g);
    let (view, hold) = g.view_at_snapshot(&at).expect("the transaction's view");
    let (viewed, trace) = engram_observe::with_trace(|| read(&view));
    drop((view, hold));
    g.rollback_owned(txn);
    assert_eq!(viewed, stood, "the view answers otherwise than its snapshot stood");
    for of in ["a term index", "a relationship term index"] {
        let taken = trace.counters().get(format!("graph.a view of a transaction's snapshot took {of} from its graph").as_str());
        assert!(taken.is_some_and(|n| *n > 0), "the view built {of} of its own: {:?}", trace.counters());
    }
    assert_eq!(read(&g), [vec![1, 5], vec![1, 5], vec![0, 60], vec![0, 60], vec![2, 4]], "the graph itself");
}

/// THE LIMIT COUNTS WORDS AS THE QUESTION IS READ: two that a dot joins are one between spaces.
#[test]
fn the_limit_of_words_counts_those_of_the_questions_analyzer() {
    let g = open(&Store::new());
    declare(&g, "whitespace");
    page(&g, 0, "w1.x1 Lantern");
    let q = (0..600).map(|i| format!("w{i}.x{i}")).collect::<Vec<_>>().join(" ");
    let search = "MATCH (n:Page) SEARCH n IN (FULLTEXT INDEX pages FOR $q LIMIT 5) RETURN n.k AS k";
    let params = || [("q".to_string(), Value::Str(q.clone()))].into_iter().collect::<BTreeMap<_, _>>();
    assert_eq!(found(&g, NODES, &q, None), [0], "six hundred words are taken for twelve hundred");
    assert_eq!(asked(&g, search, params()).expect("six hundred words"), [[Value::Int(0)]]);
    let more = hits(&g, NODES, &q, Some("simple")).map(|h| h.len());
    assert_eq!(more.expect("two different words"), 0, "`w` and `x` are no words of the index");
    let said = hits(&g, NODES, &q, Some("standard-no-stop-words")).expect_err("refused").to_string();
    assert!(said.contains("at most 1024 different words"), "{said}");
}

/// AN INDEX DROPPED AND DECLARED AGAIN BY ANOTHER ANALYZER BESIDE A QUESTION. The question read the old definition and
/// files what it builds under it: the next one may not be answered from that.
#[test]
fn an_index_declared_again_is_not_answered_from_its_predecessors_words() {
    let g = open(&Store::new());
    declare(&g, "standard-no-stop-words");
    TEXTS.iter().enumerate().for_each(|(k, text)| page(&g, k, text));
    for call in [NODES, RELS] {
        set_index_build_race_hook_for_test(Some(Box::new(|g: &Graph| {
            run(g, "DROP INDEX pages");
            run(g, "DROP INDEX notes");
            declare(g, "english");
        })));
        assert_eq!(found(&g, call, "foxes", None), [0], "the question that was under way is answered by what it read");
        assert_eq!(found(&g, call, "foxes", None), [0, 1, 5], "answered from the words of the index before it: {call}");
        run(&g, "DROP INDEX pages");
        run(&g, "DROP INDEX notes");
        declare(&g, "standard-no-stop-words");
    }
}

/// An index scored by term frequency goes by its analyzer too.
#[test]
fn an_index_of_term_frequencies_goes_by_its_analyzer() {
    let g = open(&Store::new());
    g.set_bm25_by_default(false);
    declare(&g, "english");
    TEXTS.iter().enumerate().for_each(|(k, text)| page(&g, k, text));
    assert_eq!(hits(&g, NODES, "runs", None).expect("answered"), [(0, 1f64.to_bits()), (1, 1f64.to_bits())]);
    assert_eq!(found(&g, NODES, "the foxes", None), [0, 1, 5]);
}
