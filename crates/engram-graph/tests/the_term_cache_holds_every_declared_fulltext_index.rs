#![allow(clippy::disallowed_methods)]
//! The term cache holds every fulltext index its graph declares (ledger
//! L-2667).
//!
//! A graph held eight term indexes unless the operator set another number,
//! and the ninth asked for cleared every other: thirteen declared indexes,
//! each asked in turn, were built again at nearly every query. The bound is
//! derived now, the declared number read as a slot is taken; a number the
//! operator sets is kept. At the bound one index is let go of, the least
//! recently asked, never one in its build, never all. A statement's build of
//! one is counted (`engram_term_index_builds_by_readers_total`), a warm's not.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const QUERY: &str = "CALL db.index.fulltext.queryNodes($index, 'lantern') YIELD node RETURN node.k AS k";

const BUILT: &str = "graph.term index built";
const BY_A_READER: &str = "graph.term index built by a reader";
const LET_GO: &str = "graph.term index let go of at the term cache's bound";

fn ddl(g: &Graph, src: &str) {
    run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), BTreeMap::new())
        .unwrap_or_else(|e| panic!("`{src}`: {e:?}"));
}

/// The hits of `index`, and what the search counted on this thread.
fn searched(g: &Graph, index: &str) -> (usize, BTreeMap<String, u64>) {
    let mut params = BTreeMap::new();
    params.insert("index".to_string(), Value::Str(index.into()));
    engram_observe::with_counters(|| {
        run_query(g, &parse_statement(QUERY).expect("parses"), params).expect("the search").rows.len()
    })
}

fn count(counted: &BTreeMap<String, u64>, name: &str) -> u64 {
    counted.get(name).copied().unwrap_or(0)
}

/// A graph declaring a fulltext index `name` over each label of `labels`,
/// each label with three documents.
fn declared(labels: &[(&str, &str)]) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for (name, label) in labels {
        ddl(&g, &format!("CREATE FULLTEXT INDEX {name} FOR (d:{label}) ON EACH [d.text]"));
        ddl(&g, &format!("UNWIND range(1, 3) AS k CREATE (:{label} {{k: k, text: 'lantern'}})"));
    }
    g
}

/// THIRTEEN DECLARED, EACH ASKED TWICE IN TURN, ARE BUILT THIRTEEN TIMES. No
/// bound is set: the cache holds every declared index, lets none go, and
/// each statement's build is counted as a reader's.
#[test]
fn thirteen_declared_indexes_each_asked_twice_in_turn_are_built_thirteen_times() {
    let labels: Vec<(String, String)> = (0..13).map(|i| (format!("i{i}"), format!("L{i}"))).collect();
    let pairs: Vec<(&str, &str)> = labels.iter().map(|(n, l)| (n.as_str(), l.as_str())).collect();
    let g = declared(&pairs);
    let before = engram_graph::counters::TERM_INDEX_BUILDS_BY_READERS.load(Relaxed);
    let mut counted: BTreeMap<String, u64> = BTreeMap::new();
    for _ in 0..2 {
        for (name, _) in &pairs {
            let (hits, its) = searched(&g, name);
            assert_eq!(hits, 3, "`{name}` was not answered with its three documents");
            for (k, v) in its {
                *counted.entry(k).or_default() += v;
            }
        }
    }
    assert_eq!(count(&counted, BUILT), 13, "thirteen declared indexes asked twice in turn were not built once each");
    assert_eq!(count(&counted, LET_GO), 0, "the cache let go of a declared index: {counted:?}");
    assert_eq!(count(&counted, BY_A_READER), 13, "a statement's build was not counted as a reader's: {counted:?}");
    assert!(
        engram_graph::counters::TERM_INDEX_BUILDS_BY_READERS.load(Relaxed) - before >= 13,
        "the readers' builds were not counted where the metric reads them"
    );
}

/// AT A BOUND THE OPERATOR SET, THE LEAST RECENTLY ASKED IS LET GO OF, ONE.
/// Three indexes and a bound of two, asked a, b, a, c, a, b: c lets go of b,
/// asked before a's second ask, and a stays; b then lets go of c.
#[test]
fn at_a_bound_the_operator_set_the_least_recently_asked_is_let_go_of() {
    let g = declared(&[("a", "A"), ("b", "B"), ("c", "C")]);
    g.set_term_cache_max(2);
    let builds: Vec<u64> = ["a", "b", "a", "c", "a", "b"].iter().map(|i| count(&searched(&g, i).1, BUILT)).collect();
    assert_eq!(
        builds,
        vec![1, 1, 0, 1, 0, 1],
        "at a bound of two, asked a, b, a, c, a, b, the index let go of was not the least recently asked alone"
    );
}

/// A WARM'S BUILD IS NOT A READER'S. The build after listening builds every
/// declared index, the bound derived, and counts none as a reader's.
#[test]
fn the_build_after_listening_builds_every_declared_index_and_none_as_a_reader() {
    let labels: Vec<(String, String)> = (0..13).map(|i| (format!("i{i}"), format!("L{i}"))).collect();
    let pairs: Vec<(&str, &str)> = labels.iter().map(|(n, l)| (n.as_str(), l.as_str())).collect();
    let g = declared(&pairs);
    let (done, counted) = engram_observe::with_counters(|| g.warm_fulltext_after_listening());
    assert_eq!((done.built, done.declared), (13, 13), "the build after listening did not build every index: {done}");
    assert_eq!(count(&counted, BY_A_READER), 0, "the warm's builds were counted as a reader's: {counted:?}");
    assert_eq!(count(&counted, LET_GO), 0, "the build after listening let go of an index it built: {counted:?}");
}
