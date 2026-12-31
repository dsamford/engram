//! Quantified relationships, answered over a graph with a cycle, parallel
//! relationships and a loop.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use engram_cypher::{MIN_PARSER_STACK_BYTES, parse_statement};
use engram_graph::{Graph, RunError, run_query, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The rows `src` answers, sorted.
fn rows(g: &Graph, src: &str) -> Vec<String> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
    let r = run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("`{src}`: {e}"));
    let mut out: Vec<String> = r.rows.iter().map(|row| format!("{row:?}")).collect();
    out.sort();
    out
}

fn same(g: &Graph, src: &str, want: &str) {
    assert_eq!(rows(g, src), rows(g, want), "`{src}`");
}

/// a → b → c → a, a second a → b, a loop on c, and a way out to d.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(
        &g,
        "CREATE (a:Stop {name: 'a'}), (b:Stop {name: 'b'}), (c:Stop {name: 'c'}), (d:Stop:Last {name: 'd'}), \
         (a)-[:RAIL {w: 1}]->(b), (a)-[:ROAD {w: 2}]->(b), (b)-[:RAIL {w: 3}]->(c), (c)-[:RAIL {w: 4}]->(a), \
         (c)-[:ROAD {w: 5}]->(c), (c)-[:ROAD {w: 6}]->(d)",
    );
    g
}

const BOUNDS: [(&str, &str); 9] = [
    ("{0}", "*0..0"),
    ("{1}", "*1..1"),
    ("{2}", "*2..2"),
    ("{1,3}", "*1..3"),
    ("{0,2}", "*0..2"),
    ("{,3}", "*0..3"),
    ("{2,}", "*2.."),
    ("+", "*1.."),
    ("*", "*0.."),
];

#[test]
fn each_form_answers_as_the_older_one() {
    let g = graph();
    for (quantifier, older) in BOUNDS {
        for (left, right) in [("-", "->"), ("<-", "-"), ("-", "-")] {
            for tail in ["(b) RETURN a.name, b.name, [x IN r | x.w]", "(b:Last) RETURN a.name, size(r)"] {
                same(
                    &g,
                    &format!("MATCH (a){left}[r:RAIL|ROAD]{right}{quantifier}{tail}"),
                    &format!("MATCH (a){left}[r:RAIL|ROAD{older}]{right}{tail}"),
                );
            }
            same(
                &g,
                &format!("MATCH (a {{name: 'a'}}){left}{right}{quantifier}(b) RETURN DISTINCT b.name"),
                &format!("MATCH (a {{name: 'a'}}){left}[{older}]{right}(b) RETURN DISTINCT b.name"),
            );
        }
    }
}

/// A CONDITION INSIDE is asked of each relationship, whether the walk prunes
/// by it or the finished rows are asked, and says what one written out does.
#[test]
fn a_condition_inside_answers_as_one_over_the_list() {
    let g = graph();
    for pushed in [true, false] {
        g.set_rel_predicate_pushdown(pushed);
        for (quantifier, older) in BOUNDS {
            for (inside, each) in [
                ("r WHERE r.w <> 2", "x.w <> 2"),
                ("r:!ROAD", "type(x) <> 'ROAD'"),
                ("r:!ROAD WHERE r.w > 1", "type(x) <> 'ROAD' AND x.w > 1"),
                ("r WHERE r.w > size(a.name)", "x.w > size(a.name)"),
            ] {
                same(
                    &g,
                    &format!("MATCH (a)-[{inside}]->{quantifier}(b) RETURN a.name, b.name, [x IN r | x.w]"),
                    &format!(
                        "MATCH (a)-[r{older}]->(b) WHERE all(x IN r WHERE {each}) RETURN a.name, b.name, [x IN r | x.w]"
                    ),
                );
            }
        }
    }
}

/// ANSWERS COUNTED BY HAND, which no other form of the statement decides.
#[test]
fn the_answers_are_these() {
    let g = graph();
    // By rail alone the three stops are a ring: one way from a to each, the
    // third back to a itself.
    same(
        &g,
        "MATCH (:Stop {name: 'a'})-[r:RAIL]->+(b) RETURN b.name, [x IN r | x.w]",
        "UNWIND [['b', [1]], ['c', [1, 3]], ['a', [1, 3, 4]]] AS p RETURN p[0], p[1]",
    );
    // `*` adds the way of no step.
    same(&g, "MATCH (:Stop {name: 'a'})-[r:RAIL]->*(b) RETURN count(*)", "RETURN 4");
    // The name is a list, for one step too, and empty for none.
    same(&g, "MATCH (:Stop {name: 'b'})-[r]->{1}(c) RETURN size(r), c.name", "RETURN 1, 'c'");
    same(&g, "MATCH (:Stop {name: 'b'})-[r]->{0}(c) RETURN r, c.name", "RETURN [], 'b'");
    // A condition holds of no relationship at all where there is none.
    same(&g, "MATCH (:Stop {name: 'b'})-[r WHERE false]->*(c) RETURN c.name", "RETURN 'b'");
    // A hidden name shows in no `*`.
    same(&g, "MATCH (:Stop {name: 'b'})-[:!ROAD]->{1}(c) RETURN *", "MATCH (c {name: 'c'}) RETURN *");
}

/// No relationship is walked twice in one path, a quantified one beside a
/// plain one included.
#[test]
fn a_relationship_is_used_once_in_a_path() {
    let g = graph();
    same(&g, "MATCH (:Stop {name: 'c'})-[r:ROAD]->{2}(b) RETURN b.name", "RETURN 'd'");
    same(
        &g,
        "MATCH (a)-[r]->{1,2}(b)-[s]->(c) RETURN [x IN r | x.w], s.w",
        "MATCH (a)-[r*1..2]->(b)-[s]->(c) RETURN [x IN r | x.w], s.w",
    );
    same(&g, "MATCH (a)-[r]->{1,2}(b)-[s]->(c) WHERE s IN r RETURN count(*)", "RETURN 0");
}

#[test]
fn it_answers_wherever_a_pattern_may_stand() {
    let g = graph();
    same(&g, "MATCH (a:Stop) WHERE (a)-[:RAIL]->{3}(a) RETURN a.name", "UNWIND ['a', 'b', 'c'] AS n RETURN n");
    same(
        &g,
        "MATCH (a:Stop) WHERE NOT EXISTS { (a)-->+(:Last) } RETURN a.name",
        "RETURN 'd'",
    );
    same(&g, "MATCH (a:Last) OPTIONAL MATCH (a)-[r]->+(b) RETURN a.name, r, b", "RETURN 'd' AS a, null AS r, null AS b");
    same(
        &g,
        "MATCH (a:Stop {name: 'a'}) RETURN COUNT { (a)-[:RAIL]->{1,2}() } AS n, \
         size([(a)-[:RAIL WHERE a.name = 'a']->{1,2}(b) | b]) AS m",
        "RETURN 2 AS n, 2 AS m",
    );
    same(
        &g,
        "MATCH (a:Stop {name: 'a'}) CALL (a) { MATCH (a)-[:RAIL]->+(b) RETURN count(b) AS n } RETURN n",
        "RETURN 3 AS n",
    );
    same(&g, "WITH 5 AS a, 3 AS b RETURN (a)--+(b) AS v", "RETURN 8 AS v");
}

const MOST: &str = "9223372036854775807";

/// THE GREATEST BOUND THERE IS is a bound: nothing adds one to it, or makes
/// room for as many steps.
#[test]
fn the_greatest_bound_is_walked_as_no_bound() {
    let g = graph();
    for (quantifier, as_much) in [
        (format!("{{1,{MOST}}}"), "+"),
        (format!("{{0,{MOST}}}"), "*"),
        (format!("{{,{MOST}}}"), "*"),
    ] {
        for (hop, tail) in [
            ("-[r]->", "(b) RETURN a.name, b.name, size(r)"),
            ("-[r WHERE r.w <> 2]->", "(b) RETURN a.name, b.name, size(r)"),
            ("-[:RAIL]->", "(b) RETURN DISTINCT a.name, b.name"),
            ("-[:RAIL]->", "(b)-[:ROAD]->(c) RETURN a.name, c.name"),
            ("--", "(b) RETURN count(*)"),
        ] {
            same(&g, &format!("MATCH (a){hop}{quantifier}{tail}"), &format!("MATCH (a){hop}{as_much}{tail}"));
        }
    }
    // More steps than there are relationships: none, and it says so at once.
    for quantifier in [format!("{{{MOST},}}"), format!("{{{MOST}}}")] {
        for hop in ["-[r]->", "-[r WHERE r.w > 0]->", "-[:RAIL]->", "--"] {
            same(&g, &format!("MATCH (a){hop}{quantifier}(b) RETURN count(*)"), "RETURN 0");
        }
    }
}

/// Every walk of ten nodes all joined to each other never ends in a test's
/// time: it stops at its flag, whatever its bounds.
#[test]
#[allow(clippy::disallowed_methods)] // a test's own thread and clock
fn an_endless_walk_stops_at_its_flag() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    rows(&g, "UNWIND range(0, 9) AS i CREATE (:K {i: i})");
    rows(&g, "MATCH (a:K), (b:K) WHERE a.i <> b.i CREATE (a)-[:L {w: 1}]->(b)");
    for quantifier in [format!("{{1,{MOST}}}"), format!("{{{MOST},}}"), "+".to_string()] {
        for hop in ["-[r:L]->", "-[r:L WHERE r.w = 1]->"] {
            let src = format!("MATCH (:K {{i: 0}}){hop}{quantifier}(b) RETURN count(r) AS n");
            let q = parse_statement(&src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
            let flag = Arc::new(AtomicBool::new(false));
            let (tx, rx) = mpsc::channel();
            let (graph, set) = (Arc::clone(&g), Arc::clone(&flag));
            std::thread::Builder::new()
                .stack_size(MIN_PARSER_STACK_BYTES)
                .spawn(move || {
                    let r = with_cancel(Some(set), || run_query(&graph, &q, BTreeMap::new()));
                    let _ = tx.send(r.map(|r| r.rows.len()));
                })
                .expect("spawn");
            if let Ok(early) = rx.recv_timeout(Duration::from_millis(300)) {
                panic!("`{src}` ended before its flag was set: {early:?}");
            }
            flag.store(true, Ordering::Relaxed);
            match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Err(RunError::Cancelled)) => {}
                other => panic!("`{src}`: {other:?}"),
            }
        }
    }
}
