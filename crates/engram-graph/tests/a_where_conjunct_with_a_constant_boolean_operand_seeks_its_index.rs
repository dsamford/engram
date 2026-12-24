//! A WHERE conjunct with a constant boolean operand, `x = $v OR false`, is
//! answered as `x = $v`: its index is sought, not its label scanned (ledger
//! L-2169).
//!
//! An application's moderation reads wrote `MATCH (s:Granite) WHERE
//! s.cedarFrond IN [...] AND (s.userId = $viewerId OR false)`. As one OR,
//! the conjunct named no equality, so the index on userId was not sought and
//! Granite, Document and Spreadsheet were scanned: 4.3 s each against
//! Neo4j's 2 to 4 ms under replayed load. A predicate is true, false or null, so it is its own
//! disjunction with false and its own conjunction with true; the constant
//! operand is folded away before an index is chosen.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DECKS: i64 = 3_000;
/// Owners: 301, so one owner's decks take every status in turn.
const USERS: i64 = 301;

fn params(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

fn rows(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, p.clone()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// The decks, their owners' index, and one viewer's parameters.
fn decks() -> (Graph, BTreeMap<String, Value>) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, "CREATE INDEX deck_user FOR (s:Granite) ON (s.userId)", &BTreeMap::new());
    rows(
        &g,
        &format!(
            "UNWIND range(1, {DECKS}) AS i CREATE (:Granite {{k: i, userId: 'u' + toString(i % {USERS}), \
             cedarFrond: ['quarantined', 'approved', 'rejected', 'pending'][i % 4]}})"
        ),
        &BTreeMap::new(),
    );
    (g, params(&[("viewerId", Value::Str("u7".into()))]))
}

/// The seek and scan counters a read records, by name.
fn access(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    // Once to build what it reads, once traced.
    rows(g, src, p);
    let (got, trace) = engram_observe::with_trace(|| rows(g, src, p));
    let access = trace
        .counters()
        .iter()
        .filter(|(k, _)| k.contains("seek") || k.contains("sought") || k.contains("probed") || k.contains("scan"))
        .map(|(k, v)| (k.clone(), *v))
        .collect();
    (got, access)
}

const PLAIN: &str = "MATCH (s:Granite) WHERE s.cedarFrond IN ['quarantined', 'approved', 'rejected'] \
                     AND s.userId = $viewerId RETURN s.k AS k ORDER BY k";

#[test]
fn an_equality_or_false_seeks_its_index_as_the_equality_alone_does() {
    let (g, p) = decks();
    let (want, plain) = access(&g, PLAIN, &p);
    assert_eq!(want.len(), 7, "the viewer's quarantined, approved and rejected decks: {want:?}");
    assert!(
        plain.keys().any(|k| k.contains("seek") || k.contains("sought") || k.contains("probed")),
        "the equality alone seeks its index: {plain:?}"
    );
    for form in [
        "(s.userId = $viewerId OR false)",
        "(false OR s.userId = $viewerId)",
        "(s.userId = $viewerId OR $never)",
        "(s.userId = $viewerId AND true)",
    ] {
        let src = PLAIN.replace("s.userId = $viewerId", form);
        let mut p = p.clone();
        p.insert("never".into(), Value::Bool(false));
        let (got, seen) = access(&g, &src, &p);
        assert_eq!(got, want, "{form}: the same decks");
        assert_eq!(seen, plain, "{form}: read as the equality alone is, by its index");
    }
}

#[test]
fn a_constant_that_decides_the_operand_is_not_folded_away() {
    let (g, p) = decks();
    // `x OR true` is true and `x AND false` is false whatever x: no seek on x
    // may narrow them.
    let all = rows(
        &g,
        "MATCH (s:Granite) WHERE s.cedarFrond IN ['quarantined', 'approved', 'rejected'] RETURN count(s) AS n",
        &p,
    );
    let mut p2 = p.clone();
    p2.insert("always".into(), Value::Bool(true));
    let src = PLAIN.replace("s.userId = $viewerId", "(s.userId = $viewerId OR $always)").replace(
        "RETURN s.k AS k ORDER BY k",
        "RETURN count(s) AS n",
    );
    assert_eq!(rows(&g, &src, &p2), all, "OR true keeps every deck of those statuses");
    let none = PLAIN.replace("s.userId = $viewerId", "(s.userId = $viewerId AND false)");
    assert_eq!(rows(&g, &none, &p), Vec::<Vec<Value>>::new(), "AND false keeps none");
    // A null parameter is not false: `x OR null` is not x.
    let mut p3 = p.clone();
    p3.insert("unknown".into(), Value::Null);
    let src = PLAIN.replace("s.userId = $viewerId", "(s.userId = $viewerId OR $unknown)");
    assert_eq!(rows(&g, &src, &p3).len(), 7, "x OR null holds where x holds");
}
