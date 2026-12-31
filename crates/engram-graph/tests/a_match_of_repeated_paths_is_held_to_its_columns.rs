//! A `MATCH` of repeated paths is held to an encrypted property's rules as a `MATCH` is:
//! in a repeated part, where a name is one node, and outside it, where it is the list.
//!
//! The statements are put together as trees.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::stmt::{MatchPaths, PathGroup, PathMatch, PathPattern, PathStep};
use engram_cypher::{Clause, Expr, Query, SingleQuery, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, RunError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

/// `code` is encrypted and searchable by equality.
fn graph() -> Graph {
    let rng = Arc::new(SystemKeyRng::new());
    let store = Store::with_at_rest(AtRest::new(
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [6; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        )),
        Arc::new(|| 1),
    ));
    let g = Graph::new(store.clone(), Realm(7), Namespace(1));
    let ring = Arc::clone(store.at_rest().expect("at rest").ring());
    ring.provision(Realm(7), 1).expect("tenant key");
    let mut cat = ColumnCatalog::default();
    let keys = vec![ring.create_column_key(Realm(7), 1).expect("column key")];
    let def = ColumnDef { mode: Mode::Searchable, keys, audit_reads: false, state: ColumnPhase::Active };
    cat.columns.insert("code".to_string(), def);
    g.set_columns(cat).expect("columns");
    g
}

fn clauses(src: &str) -> Vec<Clause> {
    match parse_statement(src).unwrap_or_else(|e| panic!("{src}: {e}")) {
        Query::Single(q) => q.clauses,
        Query::Union { .. } => panic!("one arm: {src}"),
    }
}

fn pattern(src: &str) -> (PathPattern, Option<Expr>) {
    match clauses(&format!("MATCH {src} RETURN 1 AS one")).remove(0) {
        Clause::Match { mut pattern, where_, .. } => (pattern.paths.remove(0), where_),
        other => panic!("{other:?}"),
    }
}

/// `MATCH (a:P) MATCH (a) (inside)+ (end)` and then `after`: `inside` with its WHERE, and
/// `end` with the clause's.
fn statement(inside: &str, end: &str, after: &str) -> Query {
    let (part, asked_inside) = pattern(inside);
    let (last, asked_outside) = pattern(end);
    let group = PathGroup { start: part.start, hops: part.hops, min: 1, max: None, where_: asked_inside };
    let path = PathMatch {
        var: None,
        selector: None,
        mode: Default::default(),
        start: pattern("(a)").0.start,
        steps: vec![(PathStep::Group(Box::new(group)), last.start)],
        where_: None,
    };
    let mut all = clauses("MATCH (a:P) RETURN 1 AS one");
    all.pop();
    let m = MatchPaths { optional: false, paths: vec![path], where_: asked_outside, seen: None };
    all.push(Clause::MatchPaths(Box::new(m)));
    all.extend(clauses(after));
    Query::Single(SingleQuery { clauses: all })
}

#[derive(Debug, PartialEq)]
enum Verdict {
    /// Past every rule: it is answered.
    Passes,
    /// By a session's rights or a property's mode.
    Refused,
}

fn verdict(g: &Graph, decrypt: &[&str], search: &[&str], q: &Query, what: &str) -> Verdict {
    let grants = ColumnGrants {
        decrypt: decrypt.iter().map(|s| s.to_string()).collect(),
        search: search.iter().map(|s| s.to_string()).collect(),
    };
    match g.with_columns(&grants, || run_query(g, q, BTreeMap::new())).expect("keys").0 {
        Ok(_) => Verdict::Passes,
        Err(RunError::Forbidden(_) | RunError::Semantic(_)) => Verdict::Refused,
        other => panic!("{what}: {other:?}"),
    }
}

const PART: &str = "(x)-[r:R]->(y)";
const ENDS: &str = "RETURN b.name AS name";

/// A PROPERTY A SESSION HOLDS NO KEY OF is refused in every place that asks one, and one
/// it may open is not.
#[test]
fn an_encrypted_property_is_refused_wherever_it_is_asked() {
    let g = graph();
    for (what, inside, end) in [
        ("a repeated part's condition", "(x)-[r:R]->(y) WHERE x.code = 'a'", "(b)"),
        ("a relationship's", "(x)-[r:R]->(y) WHERE r.code = 'a'", "(b)"),
        ("a repeated part's map", "(x {code: 'a'})-[r:R]->(y)", "(b)"),
        ("a node's map", PART, "(b {code: 'a'})"),
        ("the clause's condition", PART, "(b) WHERE b.code = 'a'"),
        ("the list outside", PART, "(b) WHERE any(n IN x WHERE n.code = 'a')"),
    ] {
        let q = statement(inside, end, ENDS);
        assert_eq!(verdict(&g, &[], &[], &q, what), Verdict::Refused, "{what}: without a key");
        assert_eq!(verdict(&g, &["code"], &[], &q, what), Verdict::Passes, "{what}: with it");
    }
    let q = statement("(x)-[r:R]->(y) WHERE x.name = 'a'", "(b)", ENDS);
    assert_eq!(verdict(&g, &[], &[], &q, "a plain property"), Verdict::Passes, "a plain property");
}

/// ONE THAT MAY BE SEARCHED is answered by its blind index where the name is one node:
/// an equality of a repeated part's condition or map too. Not a range, and not over the
/// list outside.
#[test]
fn a_searchable_property_is_searched_inside_a_repeated_part() {
    let g = graph();
    for (what, inside, end, wants) in [
        ("an equality", "(x)-[r:R]->(y) WHERE x.code = 'a'", "(b)", Verdict::Passes),
        ("a map", "(x {code: 'a'})-[r:R]->(y)", "(b)", Verdict::Passes),
        ("a map outside", PART, "(b {code: 'a'})", Verdict::Passes),
        ("a range", "(x)-[r:R]->(y) WHERE x.code > 'a'", "(b)", Verdict::Refused),
        ("the list outside", PART, "(b) WHERE any(n IN x WHERE n.code = 'a')", Verdict::Refused),
    ] {
        let q = statement(inside, end, ENDS);
        assert_eq!(verdict(&g, &[], &["code"], &q, what), wants, "{what}");
    }
}

/// WHAT A REPEATED PART HOLDS EQUAL to an encrypted value is that value to the clauses
/// after it: a session that may open it may not write it in the clear.
#[test]
fn what_a_repeated_part_holds_equal_is_not_written_in_the_clear() {
    let g = graph();
    let after = "SET b.shown = a.copy RETURN b.name AS name";
    let held = statement("(x)-[r:R]->(y) WHERE x.code = a.copy", "(b)", after);
    assert_eq!(verdict(&g, &["code"], &[], &held, "held"), Verdict::Refused, "a value held equal inside the part");
    let outside = statement(PART, "(b) WHERE b.code = a.copy", after);
    assert_eq!(verdict(&g, &["code"], &[], &outside, "outside"), Verdict::Refused, "one held equal outside it");
    let free = statement("(x)-[r:R]->(y) WHERE x.name = a.copy", "(b)", after);
    assert_eq!(verdict(&g, &["code"], &[], &free, "free"), Verdict::Passes, "one held equal to a plain property");
}
