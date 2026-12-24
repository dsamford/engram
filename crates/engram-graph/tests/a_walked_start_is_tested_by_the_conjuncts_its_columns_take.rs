//! A start whose label the per-row matcher walks is tested from the label's
//! columns by the conjuncts the column evaluator takes, the others left to
//! the WHERE: L-2284's rule for the seed, at the matcher's own column test
//! (ledger L-2232, step 2).
//!
//! A ranking reads `MATCH (s:Lantern) WHERE s.hue IN $hues AND any(n IN
//! $needles WHERE s.etching CONTAINS n) CALL { WITH s .. }`. `hue` has a
//! declared index, and the hues asked for hold more lanterns than a seek is
//! let gather one read at a time (2,048), so the start walks its label, on
//! the word that the label's columns test it. They did not: the column
//! evaluator does not take the `any(..)`, so the matcher's whole filter
//! declined, the `hue` test with it, and every lantern's record was opened
//! to keep the few percent the cached `hue` column would have kept.
//!
//! Held here: the filter is made of the conjuncts the evaluator takes, so
//! the ranking opens the lanterns `hue` keeps and no others; every answer
//! is what the same statement answers with the choice switched off
//! (`Graph::set_seed_filter_by_conjunct(false)`), which opens every lantern;
//! a start a taken conjunct raises an error of a value for is kept for the
//! WHERE, which hides the error behind a conjunct left out that is false of
//! it (ledger L-2251) and raises it where none is, on both arms.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const TESTED: &str = "interp.materialising start candidates were tested from their label's columns";
const DECLINED: &str = "interp.materialising start candidates not tested from columns: the filter declined";
const LEFT: &str = "interp.seed column filter left a conjunct it does not take to the WHERE";
const IN_FULL: &str = "graph.nodes materialised in full";
const PROJECTED: &str = "graph.projected node materialisations";

const RANKING: &str = "MATCH (s:Lantern) WHERE s.hue IN $hues AND any(n IN $needles WHERE s.etching CONTAINS n) \
                       CALL { WITH s OPTIONAL MATCH (a:Pebble)-[:BESIDE]->(s) WITH a WHERE a IS NOT NULL \
                       RETURN count(a) AS beside } \
                       WITH s, beside ORDER BY beside DESC, s.id ASC LIMIT 1000 RETURN collect([s.id, beside]) AS ranked";
/// The ranking with a conjunct the evaluator takes that divides by `d`.
const RANKING_BY_RATIO: &str = "MATCH (s:Lantern) WHERE s.hue IN $hues AND 10 / s.d > 1 AND any(n IN $needles WHERE \
                                s.etching CONTAINS n) CALL { WITH s OPTIONAL MATCH (a:Pebble)-[:BESIDE]->(s) WITH a \
                                WHERE a IS NOT NULL RETURN count(a) AS beside } \
                                WITH s, beside ORDER BY beside DESC, s.id ASC LIMIT 1000 \
                                RETURN collect([s.id, beside]) AS ranked";

/// The lanterns of the estate.
const LANTERNS: i64 = 30_000;
/// Those `s.hue IN $hues` keeps: two of each twenty-five, 2,400. More
/// than a seek gathers (2,048) and more than a sixteenth of the label: the
/// start walks its label, and the filter narrows it.
const KEPT_BY_HUE: u64 = 2_400;

fn list(xs: &[&str]) -> Value {
    Value::List(xs.iter().map(|x| Value::Str((*x).into())).collect::<Vec<_>>().into())
}

fn params(needle: &str) -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("hues".to_string(), list(&["s0", "s1", "s2", "s3"])),
        ("needles".to_string(), list(&[needle, "a-needle-no-text-holds"])),
    ])
}

/// A statement's rows.
type Rows = Vec<Vec<Value>>;
/// The counters a statement fired.
type Counters = BTreeMap<String, u64>;

fn counted(g: &Graph, src: &str, p: BTreeMap<String, Value>) -> (Result<Rows, String>, Counters) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, p));
    (r.map(|r| r.rows).map_err(|e| format!("{e:?}")), c)
}

fn count(c: &Counters, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// The nodes a statement read, whole or by a projection.
fn nodes_read(c: &Counters) -> u64 {
    count(c, IN_FULL) + count(c, PROJECTED)
}

/// Thirty thousand lanterns, `hue` declared: of each twenty-five, two carry
/// one of the four hues the ranking asks for and the rest another. One in
/// fifty names the needle in its `etching`, half of them among the kept. `d`
/// is 0 for one in fifty of the kept that do not name it, 1 elsewhere. Three
/// hundred pebbles lie beside one kept lantern each.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let ddl = parse_any("CREATE INDEX lantern_hue FOR (s:Lantern) ON (s.hue)").expect("parse");
    run_stmt(&g, &ddl, BTreeMap::new()).expect("the index");
    for lo in (1..=LANTERNS).step_by(5_000) {
        let p = BTreeMap::from([("lo".to_string(), Value::Int(lo)), ("hi".to_string(), Value::Int(lo + 4_999))]);
        let (r, _) = counted(
            &g,
            "UNWIND range($lo, $hi) AS i CREATE (:Lantern {id: i, \
             hue: CASE WHEN i % 25 < 2 THEN 's' + toString(i % 4) ELSE 'gone' END, \
             etching: CASE WHEN i % 50 = 1 OR i % 50 = 13 THEN 'an aster over ' + toString(i) ELSE 'lorem ' + toString(i) END, \
             d: CASE WHEN i % 50 = 26 THEN 0 ELSE 1 END})",
            p,
        );
        r.expect("the lanterns");
    }
    let (r, _) = counted(
        &g,
        "UNWIND range(0, 299) AS j MATCH (s:Lantern {id: 1 + 100 * j}) CREATE (:Pebble {id: j})-[:BESIDE]->(s)",
        BTreeMap::new(),
    );
    r.expect("the pebbles");
    g
}

/// What the ranking answers, worked out apart from any engine: the kept
/// lanterns that name the needle (ids of fifty plus one), each with the
/// pebbles that lie beside it (those of a hundred plus one have one), those
/// with a pebble first.
fn expected() -> Rows {
    let kept = |i: i64| i % 25 < 2;
    let names_it = |i: i64| i % 50 == 1 || i % 50 == 13;
    let beside = |i: i64| i64::from(i % 100 == 1);
    let mut ranked: Vec<(i64, i64)> = (1..=LANTERNS).filter(|&i| kept(i) && names_it(i)).map(|i| (i, beside(i))).collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    ranked.truncate(1000);
    let pairs = ranked.into_iter().map(|(i, c)| Value::List(vec![Value::Int(i), Value::Int(c)].into())).collect::<Vec<_>>();
    vec![vec![Value::List(pairs.into())]]
}

/// The ranking opens the lanterns `hue` keeps, and answers what the choice
/// switched off answers. FAILING FIRST is the switched-off arm, which is
/// what main did: the filter declined and every lantern was opened.
#[test]
fn a_walked_start_opens_only_what_its_columns_keep() {
    let g = estate();
    let want = expected();
    assert!(matches!(&want[0][0], Value::List(l) if l.len() == 600), "the oracle ranks the 600 kept lanterns that name the needle");
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        let (on, c_on) = counted(&g, RANKING, params("aster"));
        assert_eq!(on.as_ref().expect("the ranking"), &want, "columnar {columnar}: the answer");
        g.set_seed_filter_by_conjunct(false);
        let (off, c_off) = counted(&g, RANKING, params("aster"));
        g.set_seed_filter_by_conjunct(true);
        assert_eq!(off.as_ref().expect("the ranking, switched off"), &want, "columnar {columnar}: switched off");
        if !columnar {
            continue;
        }
        assert_eq!(count(&c_on, TESTED), 1, "the walked start is tested from its columns: {c_on:?}");
        assert_eq!(count(&c_on, DECLINED), 0, "and the filter does not decline");
        assert!(count(&c_on, LEFT) >= 1, "the any(..) is left to the WHERE");
        assert!(
            nodes_read(&c_on) <= KEPT_BY_HUE + 300,
            "the ranking opens the {KEPT_BY_HUE} lanterns hue keeps and the pebbles, not the label: read {}",
            nodes_read(&c_on)
        );
        assert_eq!(count(&c_off, DECLINED), 1, "switched off, the whole filter declines, as on main");
        assert!(nodes_read(&c_off) >= LANTERNS as u64, "and every lantern is opened: read {}", nodes_read(&c_off));
    }
}

/// `10 / s.d > 1` is taken from the columns and raises for the kept lanterns
/// whose `d` is 0, none of which names the needle: the `any(..)` left out is
/// false of each, and hides the division (ledger L-2251), so the ranking
/// answers as it does without that conjunct. Asked for a needle every etching
/// names, nothing hides it: the ranking raises the division, on both arms.
#[test]
fn a_taken_conjunct_that_raises_leaves_its_start_to_the_where() {
    let g = estate();
    let want = expected();
    for by_conjunct in [true, false] {
        g.set_seed_filter_by_conjunct(by_conjunct);
        let (hidden, c) = counted(&g, RANKING_BY_RATIO, params("aster"));
        assert_eq!(hidden.as_ref().expect("the division is hidden"), &want, "by conjunct {by_conjunct}");
        if by_conjunct {
            assert_eq!(count(&c, TESTED), 1, "tested from the columns: {c:?}");
        }
        let (raised, _) = counted(&g, RANKING_BY_RATIO, params(" "));
        let err = raised.expect_err("a needle every etching names hides nothing");
        assert!(err.to_lowercase().contains("zero"), "by conjunct {by_conjunct}: the division by zero, not {err}");
    }
}
