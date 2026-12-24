//! An equality answered by a seek of an index answers what the equality
//! answers (ledger L-2258).
//!
//! The index orders integers and floats as two classes and a float by its
//! bits; `=` compares an integer with a float exactly (ledger L-2314) and
//! takes the two zeroes as one. A seek that probed a value's own key and its
//! numeric twin kept -0.0 apart from 0.0, so `MATCH (e:Edge {v: x})` with x
//! a variable answered fewer rows than `WHERE e.v = x` with a literal, and
//! with a declared index a `MERGE` by such a value made a second node beside
//! the one `=` finds.
//!
//! THE ORACLE of every case is `=` itself, projected with no predicate for
//! a seek to serve: `MATCH (e:Edge) RETURN e.k, e.v = <value>`. Each
//! statement runs on a graph with declared indexes and on one with none.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DECLARED: &str = "interp.seed answered by a declared index";
const UNDECLARED: &str = "interp.seed answered by an undeclared key's index";

fn counted(g: &Graph, src: &str) -> (QueryResult, BTreeMap<String, u64>) {
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_stmt(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run `{src}`: {e:?}")), c)
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// Two hundred plain members and the edges: an integer past 2^53, the
/// float beside it and the integer that float is; the three zeroes; the
/// integers at the top of their range; a NaN and an infinity. Every member
/// has `a: 'x'`.
fn estate(declared: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if declared {
        counted(&g, "CREATE INDEX edge_v IF NOT EXISTS FOR (e:Edge) ON (e.v)");
        counted(&g, "CREATE INDEX edge_a IF NOT EXISTS FOR (e:Edge) ON (e.a)");
    }
    for q in [
        "UNWIND range(1, 200) AS i CREATE (:Edge {k: i, v: i + 10, a: 'x'})",
        "CREATE (:Edge {k: 301, v: 9007199254740993, a: 'x'}), (:Edge {k: 302, v: 9007199254740992.0, a: 'x'}), (:Edge {k: 303, v: 9007199254740992, a: 'x'})",
        "CREATE (:Edge {k: 304, v: -0.0, a: 'x'}), (:Edge {k: 305, v: 0, a: 'x'}), (:Edge {k: 306, v: 0.0, a: 'x'})",
        "CREATE (:Edge {k: 307, v: 0.0 / 0.0, a: 'x'}), (:Edge {k: 308, v: 1.0 / 0.0, a: 'x'})",
        "CREATE (:Edge {k: 309, v: 9223372036854775807, a: 'x'}), (:Edge {k: 310, v: 9223372036854775806, a: 'x'}), (:Edge {k: 311, v: 17.5, a: 'x'})",
    ] {
        counted(&g, q);
    }
    g
}

/// The values sought, each from every side of its edge.
const PROBES: [&str; 17] = [
    "9007199254740993",
    "9007199254740992.0",
    "9007199254740992",
    "9007199254740994.0",
    "-0.0",
    "0",
    "0.0",
    "17",
    "17.0",
    "17.5",
    "9223372036854775807",
    "9223372036854775806",
    "9.223372036854775807e18",
    "1.0 / 0.0",
    "-1.0 / 0.0",
    "0.0 / 0.0",
    "1000000",
];

/// The `k` of every member `=` joins `v` to: the equality projected, with
/// no predicate for a seek to serve.
fn by_equality(g: &Graph, v: &str) -> Vec<i64> {
    let (r, _) = counted(g, &format!("MATCH (e:Edge) RETURN e.k AS k, e.v = ({v}) AS eq"));
    let mut ks: Vec<i64> = r
        .rows
        .iter()
        .filter(|row| matches!(row[1], Value::Bool(true)))
        .map(|row| match row[0] {
            Value::Int(k) => k,
            ref other => panic!("k is {other:?}"),
        })
        .collect();
    ks.sort_unstable();
    ks
}

/// The `k` a statement returns, ascending, each once.
fn ks(g: &Graph, src: &str) -> (Vec<i64>, BTreeMap<String, u64>) {
    let (r, c) = counted(g, src);
    let mut ks: Vec<i64> = r
        .rows
        .iter()
        .map(|row| match row[0] {
            Value::Int(k) => k,
            ref other => panic!("k is {other:?}"),
        })
        .collect();
    ks.sort_unstable();
    ks.dedup();
    (ks, c)
}

/// The statements an equality is written as: an inline map and a WHERE over
/// a variable, a map beside a second declared key, a later MATCH by its
/// row's value, an IN over a list in a variable, and the literal forms.
const FORMS: [&str; 7] = [
    "WITH {V} AS x MATCH (e:Edge {v: x}) RETURN e.k",
    "WITH {V} AS x MATCH (e:Edge) WHERE e.v = x RETURN e.k",
    "WITH {V} AS x MATCH (e:Edge {a: 'x', v: x}) RETURN e.k",
    "UNWIND [{V}, {V}] AS x MATCH (e:Edge {v: x}) RETURN e.k",
    "WITH [{V}] AS xs MATCH (e:Edge) WHERE e.v IN xs RETURN e.k",
    "MATCH (e:Edge {v: {V}}) RETURN e.k",
    "MATCH (e:Edge) WHERE e.v = {V} RETURN e.k",
];

/// Every value through every statement, with declared indexes and with
/// none, answers the members `=` joins it to.
#[test]
fn a_seek_answers_what_the_equality_answers() {
    for (declared, by) in [(true, DECLARED), (false, UNDECLARED)] {
        let g = estate(declared);
        let mut sought = 0;
        for v in PROBES {
            let equal = by_equality(&g, v);
            for form in FORMS {
                let q = form.replace("{V}", v);
                let (found, c) = ks(&g, &q);
                assert_eq!(found, equal, "{q} (declared indexes: {declared})");
                sought += count(&c, by);
            }
        }
        assert!(sought >= 17, "the premise: the statements were answered by a seek (declared indexes: {declared}): {sought}");
    }
}

/// Each edge by name, so that a change of the estate cannot empty the test:
/// what `=` joins, and that the seek finds it.
#[test]
fn the_edges_are_found_from_every_side() {
    for declared in [true, false] {
        let g = estate(declared);
        for (v, want) in [
            ("9007199254740992.0", vec![302, 303]),
            ("9007199254740993", vec![301]),
            ("9007199254740992", vec![302, 303]),
            ("-0.0", vec![304, 305, 306]),
            ("0", vec![304, 305, 306]),
            ("0.0", vec![304, 305, 306]),
            ("9.223372036854775807e18", vec![309]),
            ("9223372036854775807", vec![309]),
            ("1.0 / 0.0", vec![308]),
            ("17.0", vec![7]),
        ] {
            assert_eq!(by_equality(&g, v), want, "the premise: what `=` joins {v} to");
            let (found, _) = ks(&g, &format!("WITH {v} AS x MATCH (e:Edge {{v: x}}) RETURN e.k"));
            assert_eq!(found, want, "{v} by a seek (declared indexes: {declared})");
        }
    }
}

/// A NaN is sought under nothing, and found by nothing: `=` is never True
/// of it. The member that holds one is in no answer.
#[test]
fn a_nan_is_sought_under_nothing() {
    for declared in [true, false] {
        let g = estate(declared);
        for form in FORMS {
            let (found, _) = ks(&g, &form.replace("{V}", "0.0 / 0.0"));
            assert!(found.is_empty(), "{form}: a NaN found {found:?}");
        }
        for v in PROBES {
            let (found, _) = ks(&g, &format!("WITH {v} AS x MATCH (e:Edge {{v: x}}) RETURN e.k"));
            assert!(!found.contains(&307), "{v} found the member that holds a NaN");
        }
    }
}

/// WHAT IS SOUGHT IS A SUPERSET, AND `=` DECIDES. A float is sought under
/// every integer that converts to it, and past 2^53 several do; `=` takes
/// the one it is (ledger L-2314). With the two integers stored and no float,
/// each integer finds itself alone, and the float finds the integer 2^53.
#[test]
fn an_integer_past_two_to_the_53_finds_itself_alone() {
    for declared in [true, false] {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        if declared {
            counted(&g, "CREATE INDEX edge_v IF NOT EXISTS FOR (e:Edge) ON (e.v)");
        }
        counted(&g, "UNWIND range(1, 200) AS i CREATE (:Edge {k: i, v: i + 10})");
        counted(&g, "CREATE (:Edge {k: 301, v: 9007199254740993}), (:Edge {k: 303, v: 9007199254740992})");
        for (v, want) in [("9007199254740993", vec![301]), ("9007199254740992", vec![303]), ("9007199254740992.0", vec![303])] {
            for form in FORMS {
                if form.contains("a: 'x'") {
                    continue;
                }
                let (found, _) = ks(&g, &form.replace("{V}", v));
                assert_eq!(found, want, "{form} with {v} (declared index: {declared})");
            }
        }
    }
}

/// A LONG LIST IS TESTED BY `=` TOO. No lane answers `x IN <list>` by a set
/// keyed on a number: the column lane indexes a constant list only when
/// every item is a string, and the evaluator only a list of nodes, by
/// identity. Held here with three hundred numbers and the edges among them,
/// written in the statement and held in a variable, so that a lane that one
/// day hashes a list of numbers is held to `=` by this test.
#[test]
fn a_long_list_of_numbers_is_tested_by_equality() {
    let mut items: Vec<String> = (1000..1296).map(|i| i.to_string()).collect();
    for (at, edge) in [(7, "0"), (90, "-0.0"), (180, "9007199254740993"), (270, "17.0")] {
        items.insert(at, edge.to_string());
    }
    assert_eq!(items.len(), 300);
    let list = format!("[{}]", items.join(", "));
    for declared in [true, false] {
        let g = estate(declared);
        // The equality projected over the list: one member, one item at a time.
        let mut want: Vec<i64> = items.iter().flat_map(|v| by_equality(&g, v)).collect();
        want.sort_unstable();
        want.dedup();
        assert_eq!(want, [7, 301, 304, 305, 306], "the premise: what `=` joins the list to");
        for statement in [
            format!("MATCH (e:Edge) WHERE e.v IN {list} RETURN e.k"),
            format!("WITH {list} AS xs MATCH (e:Edge) WHERE e.v IN xs RETURN e.k"),
            format!("MATCH (e:Edge) WHERE e.a = 'x' AND e.v IN {list} RETURN e.k"),
            format!("MATCH (e:Edge) WHERE NOT (NOT e.v IN {list}) RETURN e.k"),
            format!("UNWIND {list} AS x MATCH (e:Edge {{v: x}}) RETURN e.k"),
        ] {
            let (found, _) = ks(&g, &statement);
            assert_eq!(found, want, "{} (declared indexes: {declared})", &statement[..60]);
        }
        let (n, _) = counted(&g, &format!("MATCH (e:Edge) WHERE e.v IN {list} RETURN count(e) AS n"));
        assert_eq!(format!("{:?}", n.rows), "[[Int(5)]]", "the count (declared indexes: {declared})");
    }
}

/// A MERGE BY A MAP FINDS WHAT `=` FINDS, and so writes nothing beside it.
/// With a declared index on the key, a MERGE of 0 beside a stored -0.0 made
/// a second node: a write made on a read that missed. The float 2^53 beside
/// the integer 2^53 + 1 is another value (ledger L-2314), and is made beside
/// it, as Neo4j makes it: two nodes, the second met by the second MERGE.
#[test]
fn a_merge_by_a_map_makes_no_second_node_beside_an_equal_one() {
    for (have, merge, want) in [
        ("0", "-0.0", "[[Int(1), Int(1), Int(1)]]"),
        ("-0.0", "0", "[[Int(1), Int(1), Int(1)]]"),
        ("0.0", "0", "[[Int(1), Int(1), Int(1)]]"),
        ("-0.0", "0.0", "[[Int(1), Int(1), Int(1)]]"),
        ("9007199254740993", "9007199254740992.0", "[[Int(2), Int(1), Int(1)]]"),
        ("9007199254740992.0", "9007199254740993", "[[Int(2), Int(1), Int(1)]]"),
        ("9007199254740992", "9007199254740992.0", "[[Int(1), Int(1), Int(1)]]"),
        ("7", "7.0", "[[Int(1), Int(1), Int(1)]]"),
    ] {
        for declared in [true, false] {
            let g = Graph::new(Store::new(), Realm(1), Namespace(1));
            if declared {
                counted(&g, "CREATE INDEX m_v IF NOT EXISTS FOR (m:M) ON (m.v)");
            }
            counted(&g, "UNWIND range(1, 100) AS i CREATE (:M {v: i + 100})");
            counted(&g, &format!("CREATE (:M {{v: {have}, first: true}})"));
            for _ in 0..2 {
                counted(&g, &format!("WITH {merge} AS x MERGE (m:M {{v: x}}) ON MATCH SET m.met = true"));
            }
            let (r, _) = counted(&g, "MATCH (m:M) WHERE m.v < 100 OR m.v > 1000 RETURN count(m) AS n, count(m.met) AS met, count(m.first) AS first");
            assert_eq!(
                format!("{:?}", r.rows),
                want,
                "MERGE {{v: {merge}}} beside {have} (declared index: {declared}): the nodes, those met, the first"
            );
        }
    }
}
