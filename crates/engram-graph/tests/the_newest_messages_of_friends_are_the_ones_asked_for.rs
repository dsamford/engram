//! The newest messages of a person's friends, and statements near it, answer the rows worked
//! out by hand here: with the plans a new graph has, with the plan bound to LDBC's names asked
//! for ([`Graph::set_ic2_ordered`]), and with the general plan. Each is asked over LDBC's
//! names and over others. Unlike `a_road_made_for_one_shape_leaves_the_shapes_near_it`, which
//! holds the plans to one another, the rows are written out, so that a fault every plan shares
//! is seen; and a person with no friends, nobody's id, and a person's own messages are asked.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MERGE: &str = "interp.pipeline ic2 ordered merge";

/// Persons 1 to 5: 1 knows 2 and 3, 2 knows 5, and 4 knows nobody. The label is far too small
/// for a seek, which is where a person without friends was given everybody's.
const LOAD: [&str; 5] = [
    "UNWIND [[1, 40], [2, 50], [3, 20], [4, 30], [5, 60]] AS p CREATE (:Person {id: p[0], age: p[1]})",
    "MATCH (a:Person {id: 1}), (b:Person) WHERE b.id IN [2, 3] CREATE (a)-[:KNOWS]->(b)",
    "MATCH (a:Person {id: 2}), (b:Person {id: 5}) CREATE (a)-[:KNOWS]->(b)",
    "UNWIND [[1, 2, 10, 'x'], [2, 2, 20, 'y'], [3, 3, 30, 'x'], [4, 3, 30, 'y'], \
             [6, 1, 25, 'x'], [7, 5, 34, 'x'], [8, 4, 33, 'x']] AS m \
     MATCH (p:Person {id: m[1]}) CREATE (:Message {id: m[0], at: m[2], lang: m[3]})-[:HAS_CREATOR]->(p)",
    "MATCH (m:Message) RETURN count(m)",
];

fn renamed(q: &str) -> String {
    q.replace(":KNOWS]", ":FOLLOWS]")
        .replace(":HAS_CREATOR]", ":WRITTEN_BY]")
}

fn ints(g: &Graph, q: &str) -> Vec<i64> {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    let answer = run_query(g, &parsed, BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
    answer
        .rows
        .iter()
        .map(|r| match r.first() {
            Some(Value::Int(n)) => *n,
            other => panic!("`{q}`: a row begins with {other:?}"),
        })
        .collect()
}

fn graph(more: &[&str], rename: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in LOAD.iter().chain(more) {
        let q = if rename { renamed(q) } else { (*q).to_string() };
        let parsed = parse_statement(&q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
        run_query(&g, &parsed, BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e:?}"));
    }
    assert!(
        ints(&g, "MATCH (m:Message) RETURN count(m)")[0] >= 7,
        "the premise: the messages are there"
    );
    g
}

/// The messages' ids, newest first.
fn newest(person: i64, more: &str, tie: &str, k: usize) -> String {
    format!(
        "MATCH (p:Person {{id: {person}}})-[:KNOWS]-(f:Person)<-[:HAS_CREATOR]-(m:Message) \
         WHERE m.at <= 35{more} RETURN m.id AS i, m.at AS d ORDER BY d DESC, {tie} LIMIT {k}"
    )
}

/// `q` answers `want` by every plan and over both schemas; and whether the bound plan, asked
/// for, took it over LDBC's names.
fn holds(more: &[&str], case: &str, q: &str, want: &[i64]) -> bool {
    let mut took = false;
    for rename in [false, true] {
        let text = if rename { renamed(q) } else { q.to_string() };
        let schema = if rename {
            "other names"
        } else {
            "LDBC's names"
        };
        let g = graph(more, rename);
        assert_eq!(
            ints(&g, &text),
            want,
            "{case}, {schema}, as a new graph plans it\n{text}"
        );
        g.set_ic2_ordered(true);
        let (rows, trace) = engram_observe::with_trace(|| ints(&g, &text));
        assert_eq!(
            rows, want,
            "{case}, {schema}, with the bound plan asked for\n{text}"
        );
        let merged = trace.counters().get(MERGE).is_some_and(|n| *n > 0);
        assert!(
            !(rename && merged),
            "{case}: the bound plan took other names"
        );
        took |= merged;
        g.set_ic2_ordered(false);
        g.set_columnar_scans(false);
        assert_eq!(
            ints(&g, &text),
            want,
            "{case}, {schema}, by the general plan\n{text}"
        );
    }
    took
}

#[test]
fn a_person_with_friends_gets_their_messages_alone() {
    assert!(
        holds(&[], "three newest", &newest(1, "", "i ASC", 3), &[3, 4, 2]),
        "the premise: the plan takes its shape"
    );
    holds(
        &[],
        "all of them",
        &newest(1, "", "i ASC", 9),
        &[3, 4, 2, 1],
    );
}

#[test]
fn a_person_with_no_friends_gets_none() {
    holds(&[], "no friends", &newest(4, "", "i ASC", 9), &[]);
    holds(&[], "nobody has the id", &newest(99, "", "i ASC", 9), &[]);
}

#[test]
fn a_further_condition_is_asked() {
    holds(
        &[],
        "on the message",
        &newest(1, " AND m.lang = 'x'", "i ASC", 9),
        &[3, 1],
    );
    holds(
        &[],
        "on the friend",
        &newest(1, " AND f.age > 30", "i ASC", 9),
        &[2, 1],
    );
    holds(
        &[],
        "on the person, true",
        &newest(1, " AND p.age = 40", "i ASC", 9),
        &[3, 4, 2, 1],
    );
    holds(
        &[],
        "on the person, false",
        &newest(1, " AND p.age = 41", "i ASC", 9),
        &[],
    );
    holds(
        &[],
        "a lower date",
        &newest(1, " AND m.at >= 20", "i ASC", 9),
        &[3, 4, 2],
    );
}

#[test]
fn a_tie_at_the_limit_is_cut_in_the_order_asked() {
    holds(&[], "the lowest id", &newest(1, "", "i ASC", 1), &[3]);
    holds(&[], "the highest id", &newest(1, "", "i DESC", 1), &[4]);
}

#[test]
fn the_persons_own_messages_are_not_the_friends() {
    let own = "MATCH (p:Person {id: 1})-[:KNOWS]-(f:Person), (p)<-[:HAS_CREATOR]-(m:Message) \
         WHERE m.at <= 35 RETURN m.id AS i, m.at AS d ORDER BY d DESC, i ASC LIMIT 9";
    // Once for each friend.
    holds(&[], "the person's own", own, &[6, 6]);
}

#[test]
fn a_message_with_two_creators_is_one_row_for_each() {
    let two = "MATCH (a:Person {id: 2}), (b:Person {id: 3}) \
         CREATE (m:Message {id: 9, at: 35}), (m)-[:HAS_CREATOR]->(a), (m)-[:HAS_CREATOR]->(b)";
    holds(
        &[two],
        "two creators",
        &newest(1, "", "i ASC", 3),
        &[9, 9, 3],
    );
}
