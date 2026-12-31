//! The properties a statement reads of a hop's relationships are taken from ONE
//! read of each relationship's record (ledger L-2777), on the general road and
//! on the columnar pipeline alike.
//!
//! `WHERE m.last > $t OR m.first > $t` gathered `first` of every relationship
//! of the hop and then `last` of every one: two reads of each record, one after
//! the other on one thread, and most of the statement's time.
//!
//! The values an earlier statement read are still served, each property's own:
//! where one property is kept of some relationships and another of none, what
//! each lacks is read, and neither takes an absence for the other's.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;
use morsel_exec::TestExec;

const TOGETHER: &str = "graph.relationship properties read together from one record";
const READ: &str = "graph.column entries gathered";
const SERVED: &str = "graph.relationship property served from values already read";

fn traced(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows)
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// Two topics of `each` articles. A relationship carries `last` unless its
/// number is a multiple of three, `first` unless of five.
fn corpus(each: i64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let node = |label: &str, id: i64| {
        g.create_node(&[label.into()], &[("id".to_string(), Value::Int(id))].into_iter().collect()).expect("node")
    };
    for t in 0..2 {
        let topic = node("Tonic", t);
        for e in 0..each {
            let a = node("Article", t * each + e);
            let mut p = BTreeMap::new();
            if e % 3 != 0 {
                p.insert("last".to_string(), Value::Int(e));
            }
            if e % 5 != 0 {
                p.insert("first".to_string(), Value::Int(each - e));
            }
            g.create_rel(a, "ABOUT", topic, &p).expect("about");
        }
    }
    g
}

/// How many of a topic's `each` pass `last > at OR first > at`.
fn passing(each: i64, at: i64) -> i64 {
    (0..each).filter(|e| (e % 3 != 0 && *e > at) || (e % 5 != 0 && each - e > at)).count() as i64
}

/// The general road: a CALL's body, seeded by its row.
fn by_call(topics: &str, at: i64) -> String {
    format!(
        "MATCH (i:Tonic) WHERE i.id IN {topics} CALL {{ WITH i OPTIONAL MATCH (a:Article)-[m:ABOUT]->(i) \
         WHERE m.last > {at} OR m.first > {at} RETURN count(m) AS n }} RETURN sum(n) AS n"
    )
}

/// The columnar pipeline: one chain.
fn by_chain(at: i64) -> String {
    format!("MATCH (i:Tonic)<-[m:ABOUT]-(a:Article) WHERE m.last > {at} OR m.first > {at} RETURN count(DISTINCT m.last) AS n, count(m) AS every")
}

#[test]
fn each_record_is_read_once_for_both_properties() {
    const EACH: i64 = 300;
    let want = Value::Int(2 * passing(EACH, 250));
    for (road, src, gathers, column) in [("the general road", by_call("[0, 1]", 250), 2, 0), ("the pipeline", by_chain(250), 1, 1)] {
        let g = corpus(EACH);
        let (rows, c) = traced(&g, &src);
        assert_eq!(rows[0][column], want, "{road}");
        assert_eq!(count(&c, TOGETHER), gathers, "{road}: {c:?}");
        let read = count(&c, READ);
        assert!((600..900).contains(&read), "{road}: {read} records read for 600 relationships' two properties: {c:?}");
        // Read already, nothing committed since: served.
        let (rows, c) = traced(&g, &src);
        assert_eq!(rows[0][column], want, "{road}, again");
        assert_eq!(count(&c, TOGETHER), 0, "{road}, again: {c:?}");
        assert!(count(&c, SERVED) > 0, "{road}, again: {c:?}");
    }
}

/// One property kept of one topic's relationships, the other of none.
#[test]
fn what_each_property_lacks_is_read_whichever_was_kept() {
    const EACH: i64 = 300;
    for kept in ["m.first > 0", "m.last > 0"] {
        let g = corpus(EACH);
        let one = format!(
            "MATCH (i:Tonic {{id: 1}}) CALL {{ WITH i MATCH (a:Article)-[m:ABOUT]->(i) WHERE {kept} RETURN count(m) AS n }} RETURN n"
        );
        traced(&g, &one);
        let (rows, c) = traced(&g, &by_chain(250));
        assert!(count(&c, SERVED) > 0, "the premise: {kept} is kept of a topic: {c:?}");
        assert_eq!(rows[0][1], Value::Int(2 * passing(EACH, 250)), "kept before: {kept}");
        let fresh = traced(&corpus(EACH), &by_chain(250)).0;
        assert_eq!(rows, fresh, "kept before: {kept}");
    }
}

/// A read large enough to be split over the workers gives the same.
#[test]
fn a_read_split_over_the_workers_gives_the_same() {
    const EACH: i64 = 3_000;
    let want = Value::Int(2 * passing(EACH, 2_900));
    for width in [1, 4] {
        let g = corpus(EACH);
        g.set_exec(Some(Arc::new(TestExec(width))));
        assert_eq!(traced(&g, &by_call("[0, 1]", 2_900)).0[0][0], want, "{width} wide, the general road");
        let g = corpus(EACH);
        g.set_exec(Some(Arc::new(TestExec(width))));
        let (rows, c) = traced(&g, &by_chain(2_900));
        assert_eq!(rows[0][1], want, "{width} wide, the pipeline");
        assert_eq!(count(&c, "graph.column record-gather split across the executor") > 0, width > 1, "{width} wide: {c:?}");
    }
}
