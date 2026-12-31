//! Two things a condition asked of a hop's relationships before their rows
//! (ledger L-2777) must not change.
//!
//! A SESSION THAT MAY NOT SEE A NODE learns nothing of the relationship to it. A
//! condition that raises for that relationship, a function handed a text where
//! it wants a number, is evaluated at the hop before the node at the other end
//! is known: raised there, it would fail the statement for something the session
//! may not know is there.
//!
//! A LOOP is one relationship and stands in its node's row on both sides. A hop
//! of no direction offers it twice and takes it once.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_statement};
use engram_graph::{AccessScope, Graph, Visibility, run_query, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const ASKED: &str = "interp.expansion asked a hop's relationships their own condition before their rows";

type Answer = Result<Vec<Vec<Value>>, String>;

fn traced(g: &Graph, session: Option<&Arc<AccessScope>>, src: &str) -> (Answer, u64) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, c) = engram_observe::with_counters(|| {
        with_access(session.cloned(), || run_query(g, &q, BTreeMap::new())).map(|r| r.rows).map_err(|e| e.to_string())
    });
    (r, c.get(ASKED).copied().unwrap_or(0))
}

/// `src` on the lanes and on the general road alone, the condition asked at the
/// hop and by the WHERE alone: one answer, and what the hop asked with both on.
fn alike(g: &Graph, session: Option<&Arc<AccessScope>>, src: &str) -> (Answer, u64) {
    let mut before: Option<Answer> = None;
    for columnar in [true, false] {
        for ask in [false, true] {
            g.set_columnar_scans(columnar);
            g.set_rel_predicate_pushdown(ask);
            let (got, _) = traced(g, session, src);
            let want = before.get_or_insert_with(|| got.clone());
            assert_eq!(&got, want, "columns {columnar}, asked at the hop {ask}: `{src}`");
        }
    }
    g.set_columnar_scans(true);
    let (_, asked) = traced(g, session, src);
    (before.expect("four answers"), asked)
}

fn node(g: &Graph, labels: &[&str], id: i64) -> u64 {
    let labels: Vec<String> = labels.iter().map(|l| l.to_string()).collect();
    g.create_node(&labels, &BTreeMap::from([("id".to_string(), Value::Int(id))])).expect("node")
}

fn about(g: &Graph, from: u64, to: u64, mark: Value) {
    g.create_rel(from, "ABOUT", to, &BTreeMap::from([("mark".to_string(), mark)])).expect("about");
}

/// A hub of 100 relationships, every tenth to an article that is secret too, and
/// the marks of two of those are texts.
#[test]
fn a_condition_that_raises_for_a_hidden_relationship_says_nothing_of_it() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let hub = node(&g, &["Tonic"], 0);
    for e in 0..100i64 {
        let secret = e % 10 == 0;
        let a = node(&g, if secret { &["Article", "Secret"] } else { &["Article"] }, e);
        let mark = if e == 20 || e == 70 { Value::Str("no number".into()) } else { Value::Int(e) };
        about(&g, a, hub, mark);
    }
    let session = Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: ["Secret".to_string()].into_iter().collect() },
        ..AccessScope::default()
    });
    let seen: Vec<Vec<Value>> = (0..100i64).filter(|e| e % 10 != 0 && *e > 50).map(|e| vec![Value::Int(e)]).collect();
    let mut asked_at_the_hop = 0;
    for end in ["a:Article", "a"] {
        for from in [
            format!("MATCH (i:Tonic {{id: 0}}) MATCH ({end})-[m:ABOUT]->(i) WHERE abs(m.mark) > 50 RETURN a.id AS id ORDER BY id"),
            format!("MATCH (i:Tonic {{id: 0}}) OPTIONAL MATCH ({end})-[m:ABOUT]->(i) WHERE abs(m.mark) > 50 RETURN a.id AS id ORDER BY id"),
            format!(
                "MATCH (i:Tonic {{id: 0}}) CALL {{ WITH i MATCH ({end})-[m:ABOUT]->(i) WHERE abs(m.mark) > 50 \
                 RETURN a.id AS id, m.mark AS mark }} RETURN id ORDER BY id"
            ),
        ] {
            // The premise: whoever may see them all is told of the text.
            let (all, _) = alike(&g, None, &from);
            assert!(all.is_err(), "no error for a session that sees all: `{from}`: {all:?}");
            let (got, asked) = alike(&g, Some(&session), &from);
            assert_eq!(got.as_ref(), Ok(&seen), "`{from}`");
            asked_at_the_hop += asked;
        }
    }
    assert!(asked_at_the_hop > 0, "the premise: no hop asked the condition of a relationship");
}

/// A hub of relationships on both sides and two loops, in one visit and in a
/// row long enough to be walked a window at a time.
#[test]
fn a_loop_walked_with_no_direction_is_one_row() {
    for each in [50i64, 5_000] {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let hub = node(&g, &["Tonic"], 0);
        for e in 0..each {
            let (a, b) = (node(&g, &["Article"], e), node(&g, &["Article"], each + e));
            about(&g, hub, a, Value::Int(e));
            about(&g, b, hub, Value::Int(e));
        }
        about(&g, hub, hub, Value::Int(each));
        about(&g, hub, hub, Value::Int(-1));
        let at = each - 10;
        let body = |pattern: &str, cond: &str| {
            format!(
                "MATCH (h:Tonic {{id: 0}}) CALL {{ WITH h MATCH {pattern} WHERE {cond} \
                 RETURN count(m) AS n, count(DISTINCT m) AS each, sum(m.mark) AS marks }} RETURN n, each, marks"
            )
        };
        let one_way: i64 = (at..each).sum();
        for (pattern, cond, n, marks) in [
            // Ten each way and the loop that passes, once.
            ("(h)-[m:ABOUT]-(x)", format!("m.mark >= {at}"), 21, 2 * one_way + each),
            ("(h)-[m:ABOUT]->(x)", format!("m.mark >= {at}"), 11, one_way + each),
            ("(h)<-[m:ABOUT]-(x)", format!("m.mark >= {at}"), 11, one_way + each),
            // The other loop alone, and both, where the hop ends where it began.
            ("(h)-[m:ABOUT]-(x)", "m.mark < 0".to_string(), 1, -1),
            ("(h)-[m:ABOUT]-(h)", "m.mark <> 7".to_string(), 2, each - 1),
        ] {
            let src = body(pattern, &cond);
            let (got, asked) = alike(&g, None, &src);
            assert_eq!(got, Ok(vec![vec![Value::Int(n), Value::Int(n), Value::Int(marks)]]), "{each} each way: `{src}`");
            if pattern == "(h)-[m:ABOUT]-(x)" {
                assert_eq!(asked, 2 * each as u64 + 2, "{each} each way: each relationship is asked once, a loop too: `{src}`");
            }
        }
    }
}
