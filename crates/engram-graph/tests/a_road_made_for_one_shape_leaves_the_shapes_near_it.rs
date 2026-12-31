//! A road made for one shape of statement answers as the general plan does, or leaves the
//! statement to it (ledger L-2726). Each road here has its own shape, which it takes, and
//! shapes near it that differ in something it doesn't look at. Every one is asked with the
//! roads and without them, and the rows are the same; and over a second schema, the same
//! graph under other names, with the same rows again.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Result<Vec<Vec<Value>>, String>;

/// The names of the second schema, for those the statements below are written in.
const OTHERS: [(&str, &str); 16] = [
    (":F]", ":LIKES_IT]"),
    (":F*", ":LIKES_IT*"),
    ("|F|", "|LIKES_IT|"),
    (":G]", ":SENT_TO]"),
    (":G {", ":SENT_TO {"),
    (":H]", ":LIES_IN]"),
    (":BY]", ":PENNED]"),
    (":VIA]", ":THROUGH]"),
    (":UP", ":BELONGS_UNDER"),
    (":IN]", ":FILED_AS]"),
    (":U ", ":Member "),
    (":U)", ":Member)"),
    (":C ", ":Shelf "),
    (":C)", ":Shelf)"),
    (":Post", ":Letter"),
    (":Note", ":Parcel"),
];

fn in_the_other_schema(q: &str) -> String {
    OTHERS.iter().fold(q.to_string(), |q, (name, other)| q.replace(name, other))
}

fn run(g: &Graph, q: &str) -> Rows {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    run_query(g, &parsed, BTreeMap::new()).map(|r| r.rows).map_err(|e| format!("{e:?}"))
}

fn graph(load: &[String]) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in load {
        run(&g, q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    }
    g
}

/// What `q` answers with the roads, held to what it answers without them; and whether the road
/// that counts `road` answered it.
fn alike(g: &Graph, case: &str, road: &str, q: &str) -> (Rows, bool) {
    g.set_columnar_scans(false);
    let general = run(g, q);
    g.set_columnar_scans(true);
    let (fast, trace) = engram_observe::with_trace(|| run(g, q));
    assert_eq!(fast, general, "{case}: the roads and the general plan answer apart\n{q}");
    assert!(general.as_ref().is_ok_and(|rows| !rows.is_empty()), "{case}: the premise, that it finds rows: {general:?}");
    (fast, trace.counters().get(road).is_some_and(|n| *n > 0))
}

/// `q` is answered alike, and by the general plan: the road leaves it.
fn leaves(g: &Graph, case: &str, road: &str, q: &str) {
    let (_, took) = alike(g, case, road, q);
    assert!(!took, "{case}: the road took a shape that isn't its own");
}

/// `own`, the road's own shape, takes it; each of `near` is answered alike; and both the same
/// over the second schema.
fn hold(load: &[String], road: &str, own: &str, near: &[(&str, String)]) {
    hold_with(|_| {}, load, road, own, near);
}

/// [`hold`] over graphs a test has set up: a road that is off by default.
fn hold_with(set: fn(&Graph), load: &[String], road: &str, own: &str, near: &[(&str, String)]) {
    let g = graph(load);
    let others = graph(&load.iter().map(|q| in_the_other_schema(q)).collect::<Vec<_>>());
    set(&g);
    set(&others);
    let both = |case: &str, q: &str| {
        let renamed = in_the_other_schema(q);
        assert_ne!(renamed, q, "{case}: the premise, that the second schema has other names");
        let (rows, took) = alike(&g, case, road, q);
        assert_eq!(alike(&others, case, road, &renamed), (rows, took), "{case}: the names decided");
        took
    };
    assert!(both("its own shape", own), "the premise: the road takes its own shape");
    for (case, q) in near {
        both(case, q);
    }
}

fn text(qs: &[&str]) -> Vec<String> {
    qs.iter().map(|q| (*q).to_string()).collect()
}

#[test]
fn a_count_rolled_up_two_hops() {
    let load = text(&[
        "CREATE (a:U {name: 'a'})-[:F]->(b:U {name: 'b'})-[:F]->(a), (b)-[:F]->(c:U {name: 'c'}), (c)-[:F]->(c) RETURN 1",
        "MATCH (a:U {name: 'a'}), (b:U {name: 'b'}), (c:U {name: 'c'}) \
         CREATE (a)-[:G]->(c)-[:H]->(a), (b)-[:G]->(c), (c)-[:G]->(b) RETURN 1",
    ]);
    let near = [
        (
            "the second hop comes back",
            "MATCH (x:U)-[:G]->(y:U)-[:H]->(x) RETURN x.name AS n, count(y) AS c ORDER BY c DESC, n",
        ),
        (
            "the first hop comes back",
            "MATCH (x:U)-[:F]->(x), (x)-[:G]->(y:U) RETURN y.name AS n, count(x) AS c ORDER BY c DESC, n",
        ),
        (
            "one type twice",
            "MATCH (x:U)-[:F]->(y:U)-[:F]->(z:U) RETURN z.name AS n, count(x) AS c ORDER BY c DESC, n",
        ),
        (
            "one type there and back",
            "MATCH (x:U)-[:F]->(y:U)<-[:F]-(z:U) RETURN z.name AS n, count(x) AS c ORDER BY c DESC, n",
        ),
        (
            "one type in two paths",
            "MATCH (x:U)-[:F]->(y:U), (y)-[:F]->(z:U) RETURN z.name AS n, count(x) AS c ORDER BY c DESC, n",
        ),
        (
            "one type in two clauses",
            "MATCH (x:U)-[:F]->(y:U) MATCH (y)-[:F]->(z:U) RETURN z.name AS n, count(x) AS c ORDER BY c DESC, n",
        ),
    ];
    hold(
        &load,
        "interp.pipeline bi7 rollup",
        "MATCH (x:U)-[:G]->(y:U)-[:H]->(z:U) RETURN z.name AS n, count(x) AS c ORDER BY c DESC, n",
        &near.map(|(case, q)| (case, q.to_string())),
    );
}

#[test]
fn the_newest_of_what_a_set_points_at() {
    let mut load = text(&[
        "CREATE (:U {k: 1})-[:F]->(:U {k: 2}) RETURN 1",
        "MATCH (r:U {k: 1}), (p:U {k: 2}) CREATE (r)-[:VIA]->(p), (r)-[:VIA]->(p) RETURN 1",
    ]);
    for (label, id, at) in [("Post", 1, 10), ("Note", 2, 20), ("Post", 3, 30), ("Note", 4, 40)] {
        load.push(format!(
            "MATCH (p:U {{k: 2}}) CREATE (:{label} {{id: {id}, at: {at}, due: {}}})-[:BY]->(p) RETURN 1",
            at + if id < 3 { 5 } else { -5 }
        ));
    }
    // Four of one date, made in the order of their string ids: the node's id would cut the first.
    for sid in ["a", "b", "c", "d"] {
        load.push(format!("MATCH (p:U {{k: 2}}) CREATE (:Post {{sid: '{sid}', on: 5}})-[:BY]->(p) RETURN 1"));
    }
    let newest = |carry: &str, hop: &str, end: &str, date: &str, bound: &str, tie: &str, k: usize| {
        format!(
            "MATCH (r:U {{k: 1}})-[:{hop}]->(p:U) WITH {carry} MATCH (p)<-[:BY]-({end}) WHERE m.{date} < {bound} \
             RETURN m.{tie} AS i, m.{date} AS d ORDER BY d DESC, i ASC LIMIT {k}"
        )
    };
    let near = [
        ("the end has a label", newest("DISTINCT p", "F", "m:Post", "at", "99", "id", 2)),
        ("carried twice", newest("p", "VIA", "m", "at", "99", "id", 3)),
        ("a tie of strings", newest("DISTINCT p", "F", "m", "on", "99", "sid", 2)),
        ("a bound the node has", newest("DISTINCT p", "F", "m", "at", "m.due", "id", 3)),
    ];
    hold(
        &load,
        "interp.pipeline index-ordered topk served stage 2",
        &newest("DISTINCT p", "F", "m", "at", "99", "id", 3),
        &near,
    );
    // An end's label that every winner carries keeps the road.
    let g = graph(&load);
    let (_, took) = alike(
        &g,
        "every winner has the label",
        "interp.pipeline index-ordered topk served stage 2",
        &newest("DISTINCT p", "F", "m:Note", "at", "99", "id", 1),
    );
    assert!(took, "a label every winner has sent the statement to the general plan");
}

#[test]
fn a_tree_walked_from_a_name() {
    let load = text(&[
        "CREATE (:C {id: 1, name: 'root'})<-[:UP]-(:C {id: 2, name: 'mid'})<-[:UP]-(:C {id: 3, name: 'leaf'})\
         <-[:UP]-(:C {id: 4, name: 'tip'}) RETURN 1",
        // Two walks from `t` to `top`, one of them through a node of neither label.
        "CREATE (t:Post {id: 11, name: 't'})-[:UP]->(k:Note {id: 12, name: 'top'}), (t)-[:UP]->(:U {id: 13})-[:UP]->(k) \
         RETURN 1",
        "CREATE (:Post {id: 14, name: 'far'})-[:UP]->(:U {id: 15})-[:UP]->(:Note {id: 16, name: 'high'})\
         <-[:UP]-(:Post {id: 17, name: 'near'}) RETURN 1",
        "MATCH (c:C) CREATE (:X {n: c.id})-[:IN]->(c) RETURN 1",
        "MATCH (c:Post) CREATE (:X {n: c.id})-[:IN]->(c) RETURN 1",
    ]);
    let ids = |a: &str, walk: &str, b: &str, name: &str| {
        format!(
            "MATCH (a:{a})-[:UP{walk}]->(b:{b}) WHERE a.name = '{name}' OR b.name = '{name}' WITH collect(a.id) AS ids "
        )
    };
    let found = |a: &str, walk: &str, b: &str, name: &str| {
        ids(a, walk, b, name) + &format!("MATCH (x:X)-[:IN]->(c:{a}) WHERE c.id IN ids RETURN x.n AS n ORDER BY n LIMIT 50")
    };
    let near = [
        ("one label at both ends", found("C", "*0..", "C", "root")),
        ("a walk with an upper bound", found("Post", "*0..1", "Note", "high")),
        ("a named node whose walk goes on", found("Post", "*0..", "Note", "far")),
        (
            "a limit on the list's own row",
            ids("Post", "*0..", "Note", "top") + "LIMIT 0 MATCH (x:X)-[:IN]->(c:Post) WHERE c.id IN ids RETURN count(x) AS n",
        ),
        (
            "a list that is counted",
            ids("Post", "*0..", "Note", "top") + "MATCH (x:X)-[:IN]->(c:Post) WHERE c.id IN ids RETURN x.n AS n, size(ids) AS s ORDER BY n LIMIT 50",
        ),
    ];
    // The list is run ahead only where a test asks for it; and unasked, as a server is.
    let own = found("Post", "*0..", "Note", "top");
    let road = "interp.pipeline anchored hierarchy collect served a prelude";
    hold_with(|g| g.set_prelude_hands_on_entities(true), &load, road, &own, &near);
    let g = graph(&load);
    leaves(&g, "its own shape, unasked", road, &own);
    for (case, q) in &near {
        leaves(&g, case, road, q);
    }
}

#[test]
fn a_walk_and_then_a_hop() {
    let load = text(&[
        "UNWIND range(1, 5) AS i CREATE (:U {id: i})-[:H]->(:Note {id: 10 + i}) RETURN 1",
        "MATCH (a:U), (b:U) WHERE [a.id, b.id] IN [[1, 2], [2, 3], [3, 1], [3, 4], [5, 3]] CREATE (a)-[:F]->(b) RETURN 1",
        "MATCH (a:U), (b:U) WHERE [a.id, b.id] IN [[2, 1], [3, 4], [4, 5]] CREATE (a)-[:G]->(b) RETURN 1",
    ]);
    let walked = |from: i64, path: &str, carry: &str| {
        let (shown, by) = if carry == "b" { ("", "") } else { (", c.id AS k", ", k") };
        format!(
            "MATCH (a:U {{id: {from}}}){path} WITH DISTINCT {carry} MATCH (b)-[:H]->(d) \
             RETURN b.id AS i, d.id AS j{shown} ORDER BY i, j{by} LIMIT 50"
        )
    };
    let near = [
        ("a hop of the walk's type", walked(4, "-[:F*1..2]-(b)-[:F]-(c)", "b, c")),
        ("a hop on round a circle", walked(1, "-[:F*1..3]->(b)-[:F]->(c)", "b, c")),
        ("a hop against the walk", walked(1, "-[:F*1..3]->(b)<-[:F]-(c)", "b, c")),
        ("a hop back to the start", walked(1, "-[:F*1..2]->(b)-[:G]->(a)", "b")),
    ];
    hold(&load, "interp.pipeline multistage runs", &walked(4, "-[:F*1..2]-(b)-[:G]-(c)", "b, c"), &near);
}

#[test]
fn a_name_from_a_clause_before() {
    let load = text(&[
        "UNWIND range(1, 5) AS i CREATE (:U {id: i})-[:H]->(:Note {id: 10 + i}) RETURN 1",
        "MATCH (a:U), (b:U) WHERE [a.id, b.id] IN [[1, 2], [2, 3], [3, 1], [3, 4], [5, 3]] CREATE (a)-[:F]->(b) RETURN 1",
        "MATCH (a:U), (b:U) WHERE [a.id, b.id] IN [[2, 1], [3, 4], [4, 5]] CREATE (a)-[:G]->(b) RETURN 1",
    ]);
    let near = [
        ("at a hop's end", "MATCH (c:U {id: 4}) WITH c LIMIT 1 MATCH (a:U)-[:G]->(c) RETURN a.id AS i ORDER BY i LIMIT 9"),
        (
            "at the end of a hop after a walk",
            "MATCH (c:U {id: 4}) WITH c LIMIT 1 MATCH (a:U {id: 1})-[:F*1..2]->(b)-[:G]->(c) WITH DISTINCT b \
             MATCH (b)-[:H]->(d) RETURN b.id AS i, d.id AS j ORDER BY i, j LIMIT 9",
        ),
        (
            "a walk from two starts",
            "MATCH (a:U) WHERE a.id IN [1, 2] MATCH (a)-[:F*1..2]->(b)-[:G]->(c) WITH DISTINCT b, c \
             MATCH (b)-[:H]->(d) RETURN b.id AS i, c.id AS j, d.id AS k ORDER BY i, j, k LIMIT 9",
        ),
        (
            "written again by the RETURN",
            "MATCH (u:U {id: 1}) WITH u.id AS i MATCH (a:U)-[:G]->(b:U) RETURN b.id AS i ORDER BY i DESC LIMIT 2",
        ),
        (
            "written again by a WITH",
            "MATCH (u:U {id: 1}) WITH u.id AS i MATCH (a:U)-[:G]->(b:U) WITH b.id AS i, count(a) AS n \
             RETURN i, n ORDER BY n DESC, i LIMIT 9",
        ),
        (
            "with a label of its own",
            "MATCH (c:U {id: 3}) WITH c LIMIT 1 MATCH (c:Note)-[:G]->(b) RETURN count(b) AS n",
        ),
        (
            "a RETURN's column for the ORDER BY's",
            "MATCH (a:U)-[:F]->(b:U) WITH b, b.id AS i, count(a) AS n WHERE n > 0 ORDER BY i DESC LIMIT 2 RETURN n AS i",
        ),
        (
            "an unwound name, and a column of the collected one's",
            "MATCH (a:U)-[:F]->(b:U) WITH collect(DISTINCT b) AS bs UNWIND bs AS c MATCH (c)-[:H]->(d:Note) \
             RETURN 0 - d.id AS b, c.id AS i ORDER BY c LIMIT 2",
        ),
    ];
    // The node is run ahead only where a test asks for it; and unasked, as a server is.
    let road = "interp.recogniser claimed: the columnar pipeline";
    hold_with(
        |g| g.set_prelude_hands_on_entities(true),
        &load,
        road,
        "MATCH (c:U {id: 3}) WITH c LIMIT 1 MATCH (c)-[:G]->(b:U) RETURN b.id AS i ORDER BY i LIMIT 9",
        &near.map(|(case, q)| (case, q.to_string())),
    );
    let g = graph(&load);
    for (case, q) in near {
        let _ = alike(&g, case, road, q);
    }
    // No row is an answer too, and so are the columns' names: over one schema.
    let whole = |q: &str, on: bool| {
        g.set_columnar_scans(on);
        let answer = run_query(&g, &parse_statement(q).expect("parses"), BTreeMap::new()).expect("answers");
        (answer.columns, answer.rows)
    };
    let counted = "MATCH (u:U {id: 1}) WITH u.id AS k MATCH (a:U {id: 99})-[:G]->(b) WITH k, count(b) AS n \
         RETURN n ORDER BY n LIMIT 9";
    assert!(whole(counted, false).1.is_empty(), "the premise: no group, no row");
    assert_eq!(whole(counted, true), whole(counted, false), "a count of nothing: the roads and the general plan answer apart");
    let renamed = "MATCH (a:U)-[:F]->(b:U) WITH collect(DISTINCT b) AS bs UNWIND bs AS c MATCH (c)-[:H]->(d:Note) \
         RETURN d.id AS c ORDER BY d.id LIMIT 2";
    assert_eq!(whole(renamed, false).0, ["c"], "the premise: the column has the name it was given");
    assert_eq!(whole(renamed, true), whole(renamed, false), "a column's name: the roads and the general plan answer apart");
}

/// A first clause of one row is run ahead of the rest only where all it hands on is plain values.
#[test]
fn a_clause_that_hands_on_more_than_a_value() {
    let g = graph(&text(&[
        "UNWIND range(1, 5) AS i CREATE (:U {id: i, k: i % 2, l: [2, 4]}) RETURN 1",
        "MATCH (a:U), (b:U) WHERE [a.id, b.id] IN [[1, 2], [2, 3], [3, 1], [3, 4], [5, 3], [4, 5]] CREATE (a)-[:F]->(b) RETURN 1",
        "MATCH (a:U), (b:U) WHERE [a.id, b.id] IN [[2, 1], [3, 4], [4, 5]] CREATE (a)-[:G]->(b) RETURN 1",
    ]));
    let served = "interp.pipeline scalar prelude served";
    let runs_ahead = |q: &str| {
        g.set_columnar_scans(true);
        let (_, trace) = engram_observe::with_trace(|| run(&g, q));
        [served, "interp.pipeline list prelude served"].iter().any(|road| trace.counters().get(*road).is_some_and(|n| *n > 0))
    };
    let of_a_list = "MATCH (d:U) WITH collect(DISTINCT d) AS l MATCH (b)-[:F]->(e:U) WHERE e IN l RETURN count(e) AS n";
    for (case, q) in [
        (
            "a node read by its own map",
            "MATCH (n:U {id: 3}) WITH n LIMIT 1 MATCH (n:U {k: n.k})-[:F]-(m)<-[:F]-(o:U) WITH m.k AS x, collect(m) AS l \
             RETURN x ORDER BY x LIMIT 4",
        ),
        (
            "a node read by another's map",
            "MATCH (n:U {id: 3}) WITH n LIMIT 1 MATCH (a:U)-[:F]->(b {k: n.k}) MATCH (n)<-[r]-(:U)<-[:G]-(a:U {id: 4}) \
             WITH b.id AS i RETURN i, CASE WHEN i > 2 THEN 1 ELSE 0 END AS j",
        ),
        (
            "a map of all a node holds",
            "MATCH (n:U {id: 3}) WITH n, n.k AS k LIMIT 1 MATCH (a:U {id: 1})-[:F]-(b:U {k: k}) WITH n {.*} AS m \
             MATCH p = (c:U)-[:F]->(d)-[:G]->(e) RETURN count(DISTINCT d) AS i, count(DISTINCT e) AS j",
        ),
        ("a node a path starts from", "MATCH (n:U {id: 3}) WITH n LIMIT 1 MATCH (n)-[:F]->(b:U) RETURN b.id AS i ORDER BY i LIMIT 9"),
        ("a list of nodes", of_a_list),
        (
            "a list of nodes, grouped",
            "MATCH (d:U) WHERE d.k = 1 WITH collect(DISTINCT d) AS l MATCH (:U)-[:F]->(e:U) WHERE e IN l \
             RETURN e.id % 3 AS x, e.k AS y, count(e) AS n ORDER BY n DESC, x LIMIT 5",
        ),
        ("a list written out", "MATCH (d:U {id: 3}) WITH [d.id, 4] AS l MATCH (:U)-[:F]->(e:U) WHERE e.id IN l RETURN count(e) AS n"),
        ("a property that holds a list", "MATCH (d:U {id: 3}) WITH d.l AS l MATCH (:U)-[:F]->(e:U) WHERE e.id IN l RETURN count(e) AS n"),
    ] {
        // With the switch for a list of values as it is by default, and off.
        for on in [true, false] {
            g.set_list_prelude(on);
            assert!(!runs_ahead(q), "{case}: handed on, and put in the place of its name\n{q}");
            let _ = alike(&g, case, served, q);
        }
        g.set_list_prelude(true);
    }
    // But for a list of plain values that only an IN reads.
    let of_values = "MATCH (d:U) WHERE d.k = 1 WITH collect(d.id) AS l MATCH (:U)-[:F]->(e:U) WHERE e.id IN l RETURN count(e) AS n";
    assert!(runs_ahead(of_values), "a list of values: not made first");
    let _ = alike(&g, "a list of values", served, of_values);
    g.set_list_prelude(false);
    assert!(!runs_ahead(of_values), "a list of values: made first with its switch off");
    g.set_list_prelude(true);
    for (case, q) in [
        ("a value", "MATCH (u:U {id: 3}) WITH u.id AS i MATCH (a:U {id: i})-[:F]->(b:U) RETURN b.id AS j ORDER BY j LIMIT 9"),
        ("two values", "MATCH (u:U {id: 3}) WITH u.id AS i, u.k AS k MATCH (a:U {id: i})-[:F]->(b:U) WHERE b.k = k RETURN b.id AS j, i"),
        ("a null", "MATCH (u:U {id: 3}) WITH u.none AS i MATCH (a:U)-[:F]->(b:U) RETURN b.id AS j, i AS n ORDER BY j LIMIT 9"),
    ] {
        assert!(alike(&g, case, served, q).1, "{case}: a clause of plain values lost its road\n{q}");
    }
    g.set_prelude_hands_on_entities(true);
    assert!(runs_ahead(of_a_list), "the premise: asked for, a list is run ahead");
}

/// One name for both ends of a hop: the node has the relationship to itself.
#[test]
fn a_count_of_a_hop_to_itself() {
    let g = graph(&text(&[
        "CREATE (:U {id: 1, k: 1})-[:F]->(:V {id: 2, k: 1}) RETURN 1",
        "CREATE (b:U:V {id: 3, k: 1})-[:F]->(b), (b)-[:F]->(:V {id: 4, k: 1}), (c:U {id: 5, k: 1})-[:F]->(c) RETURN 1",
    ]));
    let road = "interp.recogniser claimed: a vectorized hop filter count";
    let one = |n: i64| -> Rows { Ok(vec![vec![Value::Int(n)]]) };
    for (case, q, right) in [
        ("one name", "MATCH (x:U)-[:F]->(x:V) WHERE x.k IS NOT NULL RETURN count(x) AS n", 1),
        ("one name, its rows", "MATCH (x:U)-[:F]->(x:V) WHERE x.k > 0 RETURN count(*) AS n", 1),
        ("one name, the other way", "MATCH (x:V)<-[:F]-(x:U) WHERE x.k > 0 RETURN count(x) AS n", 1),
        ("one name, one label", "MATCH (x:U)-[:F]->(x:U) WHERE x.k > 0 RETURN count(x) AS n", 2),
        ("two names", "MATCH (x:U)-[:F]->(y:V) WHERE y.k > 0 RETURN count(y) AS n", 3),
    ] {
        assert_eq!(alike(&g, case, road, q).0, one(right), "{case}: not the hops from a node to itself\n{q}");
    }
}

#[test]
fn a_walk_of_no_step_over_a_type_nobody_has() {
    let load = text(&[
        "UNWIND range(1, 4) AS i CREATE (:U {id: i}) RETURN 1",
        "MATCH (a:U), (b:U) WHERE b.id = a.id + 1 CREATE (a)-[:F]->(b) RETURN 1",
    ]);
    let walked = |walk: &str| {
        format!("MATCH (x:U)-{walk}(y:U) RETURN x.id AS i, count(DISTINCT y) AS c ORDER BY i LIMIT 9")
    };
    let path = |found: &str| format!("{found} RETURN d.id AS i, length(path) AS n ORDER BY i, n LIMIT 9");
    let after_a_clause = |walk: &str| {
        format!(
            "MATCH (s:U {{id: 2}}) MATCH (s){walk}(f) WHERE f.id < 4 \
             RETURN DISTINCT f.id AS i, 0 - f.id AS j ORDER BY i, j LIMIT 9"
        )
    };
    let near = [
        ("a type nobody has", walked("[:NONE*0..2]->")),
        ("a type nobody has, unbounded", walked("[:NONE*0..]->")),
        ("a type nobody has, then a hop", "MATCH (x:U)-[:NONE*0..]->(y)-[:F]->(z:U) RETURN DISTINCT x.id AS i, z.id AS j ORDER BY i, j LIMIT 9".to_string()),
        ("a hop of a type nobody has after it", "MATCH (x:U)-[:F*0..]->(y)-[:NONE]->(z:U) RETURN count(DISTINCT z) AS c".to_string()),
        ("a step asked for", "MATCH (x:U)-[:NONE*1..2]->(y:U) RETURN count(DISTINCT y) AS c".to_string()),
        ("from a sought start", "MATCH (x:U {id: 2})-[:NONE*0..2]->(y:U) RETURN count(DISTINCT y) AS c".to_string()),
        ("from a sought start, counted by row", "MATCH (x:U {id: 2})-[:NONE*0..2]->(y:U) RETURN count(y) AS c".to_string()),
        (
            "one type of three held",
            "MATCH (x:U {id: 1})-[:NONE|F|NEITHER*0..5]->(y:U) RETURN DISTINCT y.id AS i ORDER BY i LIMIT 9".to_string(),
        ),
        ("a path, one type of three held", path("MATCH path = (s:U {id: 1})-[:NONE|F|NEITHER*0..5]->(d)")),
        ("a path, no type held", path("MATCH path = (s:U {id: 1})-[:NONE|NEITHER*0..5]->(d)")),
        ("a path from a node carried on", path("MATCH (s:U {id: 1}) WITH s LIMIT 1 MATCH path = (s)-[:F*0..3]->(d)")),
        (
            "a path from a node carried on, no type held",
            path("MATCH (s:U {id: 1}) WITH s LIMIT 1 MATCH path = (s)-[:NONE*0..3]->(d)"),
        ),
        (
            "a node carried on, no type held",
            "MATCH (s:U {id: 1}) WITH s LIMIT 1 MATCH (s)-[:NONE*0..3]->(d) RETURN DISTINCT d.id AS i ORDER BY i LIMIT 9"
                .to_string(),
        ),
        ("a start of a clause before", after_a_clause("-[:F*0..3]->")),
        ("a start of a clause before, either way", after_a_clause("-[:F*0..3]-")),
        ("a start of a clause before, no type held", after_a_clause("-[:NONE*0..3]->")),
        ("a start of a clause before, either way, no type held", after_a_clause("-[:NONE*0..3]-")),
    ];
    let road = "interp.pipeline var-length BFS ran";
    hold(&load, road, &walked("[:F*0..2]->"), &near);
    let took = alike(&graph(&load), "a type nobody has", road, &near[0].1).1;
    assert!(took, "a walk of no step was sent to the general plan");
}

#[test]
fn a_column_named_as_the_node_it_was_made_from() {
    let load = text(&[
        // The values run against the order the nodes were made in.
        "UNWIND range(1, 5) AS i CREATE (:U {id: i, k: 10 - i}) RETURN 1",
        "MATCH (a:U), (b:U) WHERE b.id = a.id + 1 CREATE (a)-[:F]->(b) RETURN 1",
    ]);
    let hop = "MATCH (a:U)-[:F]->(b:U)";
    let unwound = "MATCH (a:U) WITH collect(DISTINCT a) AS l UNWIND l AS f MATCH (f)-[:F]->(m:U)";
    let near = [
        ("a page", format!("{hop} RETURN b.k AS b ORDER BY b LIMIT 2")),
        ("a page of the start", format!("{hop} RETURN a.k AS a ORDER BY a LIMIT 2")),
        ("a page the other way", format!("{hop} RETURN b.k AS b ORDER BY b DESC LIMIT 2")),
        ("a page by what the column is made into", format!("{hop} RETURN b.k AS b ORDER BY 0 - b LIMIT 2")),
        ("a page after a list", format!("{unwound} RETURN m.k AS m ORDER BY m LIMIT 2")),
        ("DISTINCT", format!("{hop} RETURN DISTINCT b.k AS b ORDER BY b LIMIT 2")),
        ("a count", format!("{hop} RETURN b.k AS b, count(a) AS n ORDER BY b LIMIT 2")),
        ("a count of its name", format!("{hop} RETURN b.k AS k, count(a) AS a ORDER BY a, k LIMIT 2")),
        ("a WITH", format!("{hop} WITH b.k AS b ORDER BY b LIMIT 2 RETURN b")),
        ("a WITH's count, its RETURN", format!("{hop} WITH b, count(a) AS n RETURN b.k AS b, n ORDER BY b LIMIT 2")),
    ];
    hold(
        &load,
        "interp.recogniser claimed: the columnar pipeline",
        &format!("{hop} RETURN b.k AS k ORDER BY k LIMIT 2"),
        &near,
    );
}

#[test]
fn a_map_named_as_the_node_it_was_made_from() {
    let load = text(&[
        // `k` runs against the order the nodes were made in.
        "UNWIND range(1, 5) AS i CREATE (:U {id: i, k: 10 - i, g: (i * 3) % 5}) RETURN 1",
        "MATCH (a:U), (b:U) WHERE b.id = a.id + 1 CREATE (a)-[:F]->(b) RETURN 1",
    ]);
    let hop = "MATCH (a:U)-[:F]->(b:U)";
    let road = "interp.recogniser claimed: the columnar pipeline";
    let g = graph(&load);
    let mut near: Vec<(&str, String)> = Vec::new();
    // The node's own map: `b.k` is one value from either, and the page keeps its road.
    for (case, made) in [("its properties", "properties(b)"), ("all of them picked", "b {.*}")] {
        for key in ["b.k", "b.k DESC", "b.none, b.k"] {
            let page = format!("{hop} RETURN {made} AS b ORDER BY {key} LIMIT 2");
            assert!(alike(&g, case, road, &page).1, "{case}: the node's own map lost its road\n{page}");
            near.push((case, page));
        }
        for (found, tail) in [(hop, ""), (hop, " LIMIT 2"), ("MATCH (b:U)", ""), ("MATCH (b:U)", " LIMIT 2")] {
            near.push((case, format!("{found} RETURN {made} AS b ORDER BY b.k{tail}")));
            near.push((case, format!("{found} RETURN DISTINCT {made} AS b ORDER BY b.k{tail}")));
            near.push((case, format!("{found} WITH {made} AS b ORDER BY b.k{tail} RETURN b.id AS i, b.k AS k")));
        }
    }
    // Other maps: a key they don't hold is null for every row, and one that holds another value orders by that.
    for (case, made) in [
        ("a key not picked", "b {.id}"),
        ("a key not in the map", "{id: b.id}"),
        ("another value under the key", "b {.*, k: b.g}"),
        ("another value under the key of a map", "{id: b.id, k: b.g}"),
        ("the key picked", "b {.id, .k}"),
        ("the key in a map", "{id: b.id, k: b.k}"),
    ] {
        for found in [hop, "MATCH (b:U)"] {
            near.push((case, format!("{found} RETURN {made} AS b ORDER BY b.k, b.id LIMIT 2")));
            near.push((case, format!("{found} RETURN DISTINCT {made} AS b ORDER BY b.k, b.id LIMIT 2")));
            near.push((case, format!("{found} WITH {made} AS b ORDER BY b.k, b.id LIMIT 2 RETURN b.id AS i")));
        }
    }
    hold(&load, road, &format!("{hop} RETURN b.id AS i ORDER BY b.k LIMIT 2"), &near);
}

/// A node read whole is its id alone on the columnar roads: one asks no function of it but
/// `id()`, and gives it out in no value.
#[test]
fn a_node_read_whole_after_a_hop() {
    let g = graph(&text(&[
        "UNWIND range(1, 4) AS i CREATE (:U {id: i, k: 10 - i}) RETURN 1",
        "MATCH (u:U {id: 3}) SET u:V RETURN 1",
        "MATCH (u:U {id: 4}) SET u:W, u.more = 1 RETURN 1",
        "MATCH (a:U), (b:U) WHERE [a.id, b.id] IN [[1, 2], [1, 3], [2, 3], [3, 4]] CREATE (a)-[:F]->(b) RETURN 1",
    ]));
    let road = "interp.recogniser claimed: the columnar pipeline";
    // Ends of other labels and other maps, so that one group for all of them is told from the
    // right ones; and the end with a label of the pattern's and without.
    let hops = ["MATCH (a:U)-[:F]->(b)", "MATCH (a:U)-[:F]->(b:U)"];
    // What its id answers, its properties one by one, and a plain column of it keep the road.
    for (case, tail) in [
        ("its properties, a plain column", "RETURN b.id AS i, properties(b) AS p ORDER BY i, a.id LIMIT 9"),
        ("its labels, a plain column", "RETURN b.id AS i, labels(b) AS l ORDER BY i, a.id LIMIT 9"),
        ("the node as key", "RETURN b AS b, count(*) AS n ORDER BY n DESC, b.id"),
        ("the node counted", "RETURN a.id AS i, count(DISTINCT b) AS n ORDER BY i"),
        ("the node collected", "RETURN a.id AS i, collect(b) AS l ORDER BY i"),
        ("its id as key", "RETURN id(b) AS j, count(*) AS n ORDER BY j"),
        ("its element id as key", "RETURN elementId(b) AS j, count(*) AS n ORDER BY j"),
        ("ordered by its element id", "RETURN b.id AS i ORDER BY elementId(b) DESC LIMIT 2"),
        ("its id collected in a map", "RETURN a.id AS i, collect({j: id(b), k: b.k}) AS l ORDER BY i"),
        ("a property by a function", "RETURN toString(b.k) AS k, count(*) AS n ORDER BY k"),
        ("a property by a CASE", "RETURN a.id AS i, sum(CASE WHEN b.id > 2 THEN b.k ELSE 0 END) AS s ORDER BY i"),
    ] {
        for hop in hops {
            let (_, took) = alike(&g, case, road, &format!("{hop} {tail}"));
            assert!(took, "{case}: what the id answers lost its road\n{hop}");
        }
    }
    for (case, tail) in [
        ("labels as key", "RETURN labels(b) AS l, count(*) AS n ORDER BY n DESC, l"),
        ("the start's labels as key", "RETURN labels(a) AS l, count(*) AS n ORDER BY l"),
        ("labels as key in a WITH", "WITH labels(b) AS l, count(*) AS n RETURN l, n ORDER BY l"),
        ("how many properties as key", "RETURN size(keys(b)) AS s, count(*) AS n ORDER BY s"),
        ("properties as key", "RETURN properties(b) AS p, count(*) AS n ORDER BY n DESC, p.id"),
        ("the greatest count of properties", "RETURN max(size(keys(b))) AS m"),
        ("labels collected", "RETURN a.id AS i, collect(labels(b)) AS l ORDER BY i"),
        ("DISTINCT labels", "RETURN DISTINCT labels(b) AS l"),
        ("labels collected once each", "RETURN collect(DISTINCT labels(b)) AS l"),
        ("how many properties, collected once each", "RETURN collect(DISTINCT size(keys(b)) > 2) AS l"),
        ("how many labels in a condition", "WHERE size(labels(b)) = 1 RETURN count(*) AS n"),
        ("a condition on how many properties", "WHERE size(keys(b)) > 2 RETURN b.id AS i ORDER BY i LIMIT 9"),
        ("a condition on its labels", "WHERE 'V' IN labels(b) RETURN b.id AS i ORDER BY i LIMIT 9"),
        ("ordered by how many properties", "RETURN b.id AS i ORDER BY size(keys(b)) DESC, i LIMIT 2"),
        ("ordered by its labels", "RETURN b.id AS i ORDER BY labels(b) DESC, i LIMIT 2"),
        ("the node by coalesce, collected", "RETURN a.id AS i, collect(coalesce(b, null)) AS l ORDER BY i"),
        ("the node by a CASE, collected", "RETURN a.id AS i, collect(CASE WHEN b.id > 2 THEN b END) AS l ORDER BY i"),
        ("the node by an ELSE, collected", "RETURN a.id AS i, collect(CASE WHEN b.id > 2 THEN null ELSE b END) AS l ORDER BY i"),
        ("the node by a CASE, counted", "RETURN a.id AS i, count(CASE WHEN b.id > 2 THEN b END) AS n ORDER BY i"),
        ("the node in a map, collected", "RETURN a.id AS i, collect({node: b, w: 1}) AS l ORDER BY i"),
        ("the node in a list, collected", "RETURN a.id AS i, collect([b]) AS l ORDER BY i"),
    ] {
        for hop in hops {
            let _ = alike(&g, case, road, &format!("{hop} {tail}"));
        }
        let _ = alike(&g, &format!("{case}, OPTIONAL"), road, &format!("MATCH (a:U) OPTIONAL MATCH (a)-[:F]->(b:U) WITH a, b {tail}"));
    }
}

/// What one aggregate needs of a node isn't what the one beside it does: `count(DISTINCT b)` needs
/// its id, `collect(b)` all of it. In either order, of either end, and wherever the second one is.
#[test]
fn a_node_given_out_beside_a_count_of_it() {
    let g = graph(&text(&[
        "UNWIND range(1, 4) AS i CREATE (:U {id: i, k: 10 - i}) RETURN 1",
        "MATCH (u:U {id: 3}) SET u:V RETURN 1",
        "MATCH (u:U {id: 4}) SET u:W, u.more = 1 RETURN 1",
        "MATCH (a:U), (b:U) WHERE [a.id, b.id] IN [[1, 2], [1, 3], [2, 3], [3, 4]] CREATE (a)-[:F {w: b.id}]->(b) RETURN 1",
    ]));
    let road = "interp.recogniser claimed: the columnar pipeline";
    let hops = ["MATCH (a:U)-[r:F]->(b)", "MATCH (a:U)-[r:F]->(b:U)", "MATCH (a:U) OPTIONAL MATCH (a)-[r:F]->(b:U)"];
    // Both columns are the road's to answer still.
    for (case, tail) in [
        ("collected, then counted", "RETURN collect(b) AS l, count(DISTINCT b) AS n"),
        ("counted, then collected", "RETURN count(DISTINCT b) AS n, collect(b) AS l"),
        ("collected once each", "RETURN collect(DISTINCT b) AS l, count(DISTINCT b) AS n"),
        ("collected twice", "RETURN collect(b) AS l, count(DISTINCT b) AS n, collect(DISTINCT b) AS m"),
        ("collected and counted by start", "RETURN a.id AS i, collect(b) AS l, count(DISTINCT b) AS n ORDER BY i"),
        ("collected and counted in a WITH", "WITH collect(b) AS l, count(DISTINCT b) AS n RETURN l, n"),
        ("the first of them", "RETURN head(collect(b)) AS f, count(DISTINCT b) AS n"),
    ] {
        for hop in hops {
            let (_, took) = alike(&g, case, road, &format!("{hop} {tail}"));
            assert!(took, "{case}: a node given out beside a count of it lost its road\n{hop}");
        }
    }
    for (case, tail) in [
        ("the start", "RETURN collect(a) AS l, count(DISTINCT a) AS n"),
        ("both ends", "RETURN collect(a) AS l, count(DISTINCT a) AS n, collect(b) AS m, count(DISTINCT b) AS o"),
        ("one end counted, the other collected", "RETURN count(DISTINCT a) AS n, collect(b) AS l"),
        ("a property of the first", "RETURN collect(b)[0].k AS k, count(DISTINCT b) AS n"),
        ("the labels of the first", "RETURN labels(head(collect(b))) AS l, count(DISTINCT b) AS n"),
        ("a list of what they hold", "RETURN [x IN collect(b) | x.k] AS l, count(DISTINCT b) AS n"),
        ("a property as key", "RETURN b.k AS k, collect(b) AS l, count(DISTINCT b) AS n ORDER BY k"),
        ("the node as key", "RETURN b AS b, collect(b) AS l, count(DISTINCT b) AS n ORDER BY b.id"),
        ("ordered by the count", "RETURN a.id AS i, collect(b) AS l, count(DISTINCT b) AS n ORDER BY count(DISTINCT b) DESC, i"),
        ("ordered by the count, a page", "RETURN a.id AS i, collect(b) AS l, count(DISTINCT b) AS n ORDER BY n DESC, i LIMIT 2"),
        ("ordered by the list", "RETURN a.id AS i, collect(b) AS l, count(DISTINCT b) AS n ORDER BY size(l) DESC, i"),
        ("a condition on the count", "WITH a, collect(b) AS l, count(DISTINCT b) AS n WHERE n > 1 RETURN a.id AS i, l"),
        ("a condition on the list", "WITH a, collect(b) AS l, count(DISTINCT b) AS n WHERE l[0].k > 0 RETURN a.id AS i, n ORDER BY i"),
        ("the least", "RETURN min(b) AS m, count(DISTINCT b) AS n"),
        ("the greatest", "RETURN a.id AS i, max(b) AS m, count(DISTINCT b) AS n ORDER BY i"),
        ("the relationship", "RETURN collect(r) AS l, count(DISTINCT r) AS n, count(DISTINCT b) AS m"),
    ] {
        for hop in hops {
            let _ = alike(&g, case, road, &format!("{hop} {tail}"));
        }
    }
    // And by hand: 2, 3, 3 and 4 are reached, their `k` 8, 7, 7 and 6.
    for hop in hops {
        let q = format!("{hop} WITH collect(b) AS l, count(DISTINCT b) AS n RETURN reduce(s = 0, x IN l | s + x.k) AS s, size(l) AS m, n");
        for roads in [false, true] {
            g.set_columnar_scans(roads);
            let right = vec![vec![Value::Int(28), Value::Int(4), Value::Int(3)]];
            assert_eq!(run(&g, &q), Ok(right), "what the collected nodes hold, roads {roads}\n{q}");
        }
    }
}

/// A count over a MATCH that finds nothing: one row of 0 where nothing groups it, none where something does.
#[test]
fn a_count_of_no_match() {
    let g = graph(&text(&[
        "UNWIND range(1, 4) AS i CREATE (:U {id: i}) RETURN 1",
        "MATCH (a:U), (b:U) WHERE [a.id, b.id] IN [[1, 2], [1, 3], [2, 3]] CREATE (a)-[:F]->(b) RETURN 1",
    ]));
    let folded = "interp.chain count folded into its projection";
    let none = "MATCH (a {id: 4}) WITH a MATCH (a)-[:F]->(b)";
    let some = "MATCH (a) WITH a MATCH (a)-[:F]->(b)";
    let cases: [(&str, String, bool, &[&[i64]]); 13] = [
        ("alone", format!("{none} WITH count(b) AS n RETURN n"), true, &[&[0]]),
        ("alone, rows", format!("{none} WITH count(*) AS n RETURN n"), true, &[&[0]]),
        ("two counts", format!("{none} WITH count(b) AS n, count(*) AS m RETURN n, m"), true, &[&[0, 0]]),
        (
            "a sum and a list beside",
            format!("{none} WITH count(b) AS n, sum(b.id) AS s, collect(b.id) AS l RETURN n, s, size(l) AS z"),
            false,
            &[&[0, 0, 0]],
        ),
        ("asked for none", format!("{none} WITH count(b) AS n WHERE n = 0 RETURN n"), true, &[&[0]]),
        ("asked for some", format!("{none} WITH count(b) AS n WHERE n > 0 RETURN n"), true, &[]),
        ("grouped", format!("{none} WITH a, count(b) AS n RETURN a.id AS i, n"), true, &[]),
        ("grouped by a constant", format!("{none} WITH 1 AS one, count(b) AS n RETURN n"), true, &[]),
        ("no start either", "MATCH (a {id: 99}) WITH a MATCH (a)-[:F]->(b) WITH count(b) AS n RETURN n".to_string(), true, &[&[0]]),
        ("a RETURN", format!("{none} RETURN count(b) AS n"), false, &[&[0]]),
        ("found, alone", format!("{some} WITH count(b) AS n RETURN n"), true, &[&[3]]),
        ("found, grouped", format!("{some} WITH a, count(b) AS n RETURN a.id AS i, n ORDER BY i"), true, &[&[1, 2], &[2, 1]]),
        ("found, asked for none", format!("{some} WITH count(b) AS n WHERE n = 0 RETURN n"), true, &[]),
    ];
    for (case, q, folds, right) in cases {
        let right: Vec<Vec<Value>> = right.iter().map(|r| r.iter().map(|v| Value::Int(*v)).collect()).collect();
        for roads in [false, true] {
            g.set_columnar_scans(roads);
            let (rows, trace) = engram_observe::with_trace(|| run(&g, &q));
            assert_eq!(rows, Ok(right.clone()), "{case}: not the count of what matched, roads {roads}\n{q}");
            assert!(
                roads || trace.counters().contains_key(folded) == folds,
                "{case}: the premise, that the general plan folds the count or doesn't\n{q}"
            );
        }
    }
}

/// Each statement's rows, held to those worked out by hand from the relationships given.
fn shortest_over(joined: &str, cases: &[(&str, &str, &[[i64; 2]])]) {
    let g = graph(&[
        "UNWIND range(1, 6) AS i CREATE (:U {id: i}) RETURN 1".to_string(),
        format!("UNWIND {joined} AS e MATCH (a:U), (b:U) WHERE a.id = e[0] AND b.id = e[1] CREATE (a)-[:F]->(b) RETURN 1"),
    ]);
    for (case, q, right) in cases {
        let right: Vec<Vec<Value>> = right.iter().map(|r| r.iter().map(|v| Value::Int(*v)).collect()).collect();
        let (rows, _) = alike(&g, case, "", q);
        assert_eq!(rows, Ok(right), "{case}: not the shortest paths of each pair of ends\n{q}");
    }
}

/// Two ways of one length from 1 to 4, by 2 and by 3, and a longer one by 5 and 6.
#[test]
fn two_shortest_paths_of_one_pair_are_one_or_both() {
    shortest_over("[[1, 2], [1, 3], [2, 4], [3, 4], [1, 5], [5, 6], [6, 4]]", &[
        (
            "a named path between two",
            "MATCH p = shortestPath((a:U {id: 1})-[:F*1..]->(d:U {id: 4})) RETURN length(p), size(nodes(p))",
            &[[2, 3]],
        ),
        (
            "every named path between two",
            "MATCH p = allShortestPaths((a:U {id: 1})-[:F*1..]->(d:U {id: 4})) RETURN length(p), size(nodes(p))",
            &[[2, 3], [2, 3]],
        ),
        (
            "a named path to each",
            "MATCH p = shortestPath((a:U {id: 1})-[:F*1..]->(d)) RETURN d.id, length(p) ORDER BY d.id",
            &[[2, 1], [3, 1], [4, 2], [5, 1], [6, 2]],
        ),
        (
            "every named path to each",
            "MATCH p = allShortestPaths((a:U {id: 1})-[:F*1..]->(d)) RETURN d.id, length(p) ORDER BY d.id",
            &[[2, 1], [3, 1], [4, 2], [4, 2], [5, 1], [6, 2]],
        ),
        (
            "the relationships named",
            "MATCH shortestPath((a:U {id: 1})-[r:F*1..]->(d)) RETURN d.id, size(r) ORDER BY d.id",
            &[[2, 1], [3, 1], [4, 2], [5, 1], [6, 2]],
        ),
        (
            "the relationships named, every one",
            "MATCH allShortestPaths((a:U {id: 1})-[r:F*1..]->(d)) RETURN d.id, size(r) ORDER BY d.id",
            &[[2, 1], [3, 1], [4, 2], [4, 2], [5, 1], [6, 2]],
        ),
        (
            "a start unnamed",
            "MATCH shortestPath((:U)-[:F*1..]->(d)) RETURN d.id, count(*) ORDER BY d.id",
            &[[2, 1], [3, 1], [4, 5], [5, 1], [6, 2]],
        ),
        (
            "a start unnamed, every one",
            "MATCH allShortestPaths((:U)-[:F*1..]->(d)) RETURN d.id, count(*) ORDER BY d.id",
            &[[2, 1], [3, 1], [4, 6], [5, 1], [6, 2]],
        ),
        (
            "an end unnamed",
            "MATCH shortestPath((a:U)-[:F*1..]->()) RETURN a.id, count(*) ORDER BY a.id",
            &[[1, 5], [2, 1], [3, 1], [5, 2], [6, 1]],
        ),
        (
            "an end unnamed, every one",
            "MATCH allShortestPaths((a:U)-[:F*1..]->()) RETURN a.id, count(*) ORDER BY a.id",
            &[[1, 6], [2, 1], [3, 1], [5, 2], [6, 1]],
        ),
        ("both unnamed", "MATCH shortestPath((:U)-[:F*1..]->()) RETURN count(*), 0", &[[10, 0]]),
        ("both unnamed, every one", "MATCH allShortestPaths((:U)-[:F*1..]->()) RETURN count(*), 0", &[[11, 0]]),
        (
            "one pair for each of two rows",
            "UNWIND [1, 2] AS i MATCH shortestPath((a:U {id: 1})-[:F*1..]->(d:U {id: 4})) RETURN i, d.id ORDER BY i",
            &[[1, 4], [2, 4]],
        ),
        (
            "one pair for each of two rows, every one",
            "UNWIND [1, 2] AS i MATCH allShortestPaths((a:U {id: 1})-[:F*1..]->(d:U {id: 4})) RETURN i, d.id ORDER BY i",
            &[[1, 4], [1, 4], [2, 4], [2, 4]],
        ),
    ]);
}

/// What a shortest path binds where the pattern's own maps find both its ends. From 1 to 4 by 2, a
/// longer way by 5 and 6, back from 4 to 1, and nothing to or from 3.
#[test]
fn a_shortest_path_binds_the_ends_its_maps_find() {
    /// A null, among the numbers below.
    const NONE: i64 = i64::MIN;
    let g = graph(&text(&[
        "UNWIND range(1, 6) AS i CREATE (:U {id: i, g: i % 2}) RETURN 1",
        "UNWIND [[1, 2], [2, 4], [4, 1], [1, 5], [5, 6], [6, 4]] AS e MATCH (a:U), (b:U) \
         WHERE a.id = e[0] AND b.id = e[1] CREATE (a)-[:F]->(b) RETURN 1",
    ]));
    let none = "CASE WHEN p IS NULL THEN 1 ELSE 0 END, CASE WHEN r IS NULL THEN 1 ELSE 0 END";
    for walk in ["*1..", "*..20"] {
        let path = |a: &str, d: &str| format!("MATCH p = shortestPath(({a})-[r:F{walk}]->({d}))");
        let found = path("a:U {id: 1}", "d:U {id: 4}");
        let lost = path("a:U {id: 1}", "d:U {id: 3}");
        let cases: [(&str, String, &[&[i64]]); 19] = [
            ("both ends read", format!("{found} RETURN a.id, d.id, length(p)"), &[&[1, 4, 2]]),
            ("the start read", format!("{found} RETURN a.id"), &[&[1]]),
            ("the end read", format!("{found} RETURN d.id"), &[&[4]]),
            ("neither read", format!("{found} RETURN length(p)"), &[&[2]]),
            ("the end in a later MATCH", format!("{found} MATCH (x:U {{id: 6}})-[:F]->(d) RETURN x.id, d.id"), &[&[6, 4]]),
            ("the end carried on", format!("{found} WITH d, length(p) AS n MATCH (d)-[:F]->(x) RETURN x.id, n"), &[&[1, 2]]),
            ("the end in a WHERE that holds", format!("{found} WHERE d.g = 0 AND a.g = 1 RETURN d.id"), &[&[4]]),
            ("the end in a WHERE that doesn't", format!("{found} WHERE d.g = 1 RETURN d.id"), &[]),
            ("the end in an ORDER BY", format!("{found} RETURN length(p) AS n ORDER BY d.id"), &[&[2]]),
            ("the relationships", format!("{found} RETURN size(r), d.id"), &[&[2, 4]]),
            (
                "the relationships, both ends bound before",
                format!("MATCH (a:U {{id: 1}}), (d:U {{id: 4}}) {} RETURN size(r), a.id, d.id", path("a", "d")),
                &[&[2, 1, 4]],
            ),
            ("one end bound before", format!("MATCH (a:U {{id: 1}}) {} RETURN a.id, d.id", path("a", "d:U {id: 4}")), &[&[1, 4]]),
            ("no way there", format!("{lost} RETURN a.id, d.id"), &[]),
            ("no way there, OPTIONAL", format!("OPTIONAL {lost} RETURN a.id, d.id, {none}"), &[&[NONE, NONE, 1, 1]]),
            (
                "no way there, OPTIONAL, the start bound before",
                format!("MATCH (a:U {{id: 1}}) OPTIONAL {} RETURN a.id, d.id, {none}", path("a", "d:U {id: 3}")),
                &[&[1, NONE, 1, 1]],
            ),
            ("a way there, OPTIONAL", format!("OPTIONAL {found} RETURN a.id, d.id, {none}"), &[&[1, 4, 0, 0]]),
            (
                "from a node to itself",
                format!("{} RETURN a.id, d.id, length(p), size(r)", path("a:U {id: 1}", "d:U {id: 1}")),
                &[&[1, 1, 3, 3]],
            ),
            (
                "the end by each row",
                format!("UNWIND [2, 4, 3] AS i {} RETURN i, a.id, d.id, length(p) ORDER BY i", path("a:U {id: 1}", "d:U {id: i}")),
                &[&[2, 1, 2, 1], &[4, 1, 4, 2]],
            ),
            (
                "pairs, only their length read",
                format!(
                    "UNWIND [[1, 4], [5, 4]] AS e {} RETURN e[0], length(p) ORDER BY e[0]",
                    path("a:U {id: e[0]}", "d:U {id: e[1]}")
                ),
                &[&[1, 2], &[5, 2]],
            ),
        ];
        for (case, q, right) in cases {
            let value = |v: &i64| if *v == NONE { Value::Null } else { Value::Int(*v) };
            let right: Vec<Vec<Value>> = right.iter().map(|r| r.iter().map(value).collect()).collect();
            for roads in [false, true] {
                g.set_columnar_scans(roads);
                assert_eq!(run(&g, &q), Ok(right.clone()), "{case}: not what the path and its ends are, roads {roads}\n{q}");
            }
        }
        // As it is written most: the ends by parameters, and the nodes of the path one by one.
        let q = format!("{} RETURN [n IN nodes(p) | n.id] AS path", path("a:U {id: $1}", "d:U {id: $2}"));
        let ends = |d: i64| BTreeMap::from([("1".to_string(), Value::Int(1)), ("2".to_string(), Value::Int(d))]);
        let by = Value::List(vec![Value::Int(1), Value::Int(2), Value::Int(4)].into());
        for roads in [false, true] {
            g.set_columnar_scans(roads);
            for (d, right) in [(4, vec![vec![by.clone()]]), (3, vec![])] {
                let parsed = parse_statement(&q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
                let rows = run_query(&g, &parsed, ends(d)).map(|r| r.rows).map_err(|e| format!("{e:?}"));
                assert_eq!(rows, Ok(right), "the nodes of the path to {d}, roads {roads}\n{q}");
            }
        }
    }
}

/// Round to 1 again by 2, and a longer way round by 4 and 5.
#[test]
fn a_shortest_path_from_a_node_to_itself() {
    shortest_over("[[1, 2], [2, 1], [1, 4], [4, 5], [5, 1]]", &[
        (
            "to each, itself among them",
            "MATCH p = shortestPath((a:U {id: 1})-[:F*1..]->(b)) RETURN b.id, length(p) ORDER BY b.id",
            &[[1, 2], [2, 1], [4, 1], [5, 2]],
        ),
        (
            "to each, every one",
            "MATCH p = allShortestPaths((a:U {id: 1})-[:F*1..]->(b)) RETURN b.id, length(p) ORDER BY b.id",
            &[[1, 2], [2, 1], [4, 1], [5, 2]],
        ),
        (
            "to itself by its name",
            "MATCH p = shortestPath((a:U {id: 1})-[:F*1..]->(a)) RETURN length(p), size(nodes(p))",
            &[[2, 3]],
        ),
        (
            "to itself by its name, every one",
            "MATCH p = allShortestPaths((a:U {id: 1})-[:F*1..]->(a)) RETURN length(p), size(nodes(p))",
            &[[2, 3]],
        ),
        (
            "to itself by its key",
            "MATCH p = shortestPath((a:U {id: 1})-[:F*1..]->(b:U {id: 1})) RETURN length(p), size(nodes(p))",
            &[[2, 3]],
        ),
    ]);
}

#[test]
fn a_shortest_path_is_one_for_each_pair_of_ends() {
    // Two ways from 1 to 2 at once, a longer one by 5, and 4 behind 2.
    let load = text(&[
        "UNWIND range(1, 5) AS i CREATE (:U {id: i}) RETURN 1",
        "UNWIND [[1, 2], [1, 2], [1, 5], [5, 2], [2, 4], [3, 2]] AS e MATCH (a:U), (b:U) \
         WHERE a.id = e[0] AND b.id = e[1] CREATE (a)-[:F]->(b) RETURN 1",
    ]);
    let g = graph(&load);
    let int = |rows: &[[i64; 2]]| rows.iter().map(|r| r.iter().map(|v| Value::Int(*v)).collect()).collect::<Vec<Vec<Value>>>();
    for (case, q, right) in [
        ("both ends named", "MATCH shortestPath((a:U)-[:F*1..]->(b)) RETURN b.id, count(*) ORDER BY b.id", int(&[[2, 3], [4, 4], [5, 1]])),
        ("a start unnamed", "MATCH shortestPath((:U)-[:F*1..]->(b)) RETURN b.id, count(*) ORDER BY b.id", int(&[[2, 3], [4, 4], [5, 1]])),
        ("a start unnamed, one hop", "MATCH shortestPath((:U)-[:F]->(b)) RETURN b.id, count(*) ORDER BY b.id", int(&[[2, 3], [4, 1], [5, 1]])),
        ("an end unnamed", "MATCH shortestPath((a:U)-[:F*1..]->(:U)) RETURN a.id, count(*) ORDER BY a.id", int(&[[1, 3], [2, 1], [3, 2], [5, 2]])),
        (
            "the relationships named",
            "MATCH shortestPath((a:U {id: 1})-[r:F*1..]->(b)) RETURN b.id, size(r) ORDER BY b.id, size(r)",
            int(&[[2, 1], [4, 2], [5, 1]]),
        ),
        (
            "every shortest one, the relationships named",
            "MATCH allShortestPaths((a:U {id: 1})-[r:F*1..]->(b)) RETURN b.id, size(r) ORDER BY b.id, size(r)",
            int(&[[2, 1], [2, 1], [4, 2], [4, 2], [5, 1]]),
        ),
    ] {
        let (rows, _) = alike(&g, case, "", q);
        assert_eq!(rows, Ok(right), "{case}: not one shortest path for each pair of ends");
    }
}

#[test]
fn a_shortest_path_of_one_hop() {
    let load = text(&["CREATE (a:U {id: 1})-[:F]->(b:U {id: 2}), (a)-[:F]->(b), (b)-[:F]->(:U {id: 3}) RETURN 1"]);
    let renamed: Vec<String> = load.iter().map(|q| in_the_other_schema(q)).collect();
    let (g, others) = (graph(&load), graph(&renamed));
    for (case, road, q) in [
        (
            "a page",
            "interp.recogniser claimed: a vectorized hop top-k",
            "MATCH shortestPath((a:U)-[:F]->(b:U)) RETURN a.id AS i, b.id AS j ORDER BY a.id, b.id LIMIT 9",
        ),
        (
            "a count",
            "interp.recogniser claimed: a vectorized hop filter count",
            "MATCH shortestPath((a:U)-[:F]->(b:U)) WHERE b.id > 0 RETURN count(*)",
        ),
        (
            "after a list",
            "interp.recogniser claimed: a vectorized collect top-k",
            "MATCH (a:U) WITH collect(DISTINCT a) AS l UNWIND l AS f MATCH shortestPath((f)-[:F]->(m)) \
             RETURN f.id AS i, m.id AS j ORDER BY f.id, m.id LIMIT 9",
        ),
    ] {
        leaves(&g, case, road, q);
        leaves(&others, case, road, &in_the_other_schema(q));
    }
}

#[test]
fn a_count_over_a_collected_set() {
    let load = text(&[
        "UNWIND range(1, 3) AS i CREATE (:U {id: i}) RETURN 1",
        "MATCH (a:U), (b:U) WHERE [a.id, b.id] IN [[1, 2], [2, 3]] CREATE (a)-[:F]->(b) RETURN 1",
        "MATCH (a:U {id: 2}), (b:U {id: 3}) CREATE (p:C {id: 11}), (a)-[:G {at: 5}]->(p), (b)-[:G {at: 5}]->(p), \
         (b)-[:G {at: 1}]->(:C {id: 12}), (a)-[:H]->(d:Note {id: 21}), (p)-[:BY]->(d) RETURN 1",
    ]);
    let staged = |after: i64, rest: &str| {
        format!(
            "MATCH (u:U {{id: 1}})-[:F*1..2]-(f) WHERE NOT u = f WITH DISTINCT f MATCH (f)-[m:G]->(p) WHERE m.at > {after} \
             WITH p, collect(f) AS fs OPTIONAL MATCH (f)-[:H]->(d)<-[:BY]-(p) WHERE f IN fs {rest}"
        )
    };
    let near = [
        ("rows counted", staged(0, "WITH p, count(*) AS n RETURN p.id, n ORDER BY n DESC, p.id LIMIT 9")),
        ("a constant counted", staged(0, "WITH p, count(1) AS n RETURN p.id, n ORDER BY n DESC, p.id LIMIT 9")),
        ("one group of rows", staged(0, "WITH count(*) AS n RETURN n")),
        ("grouped by the last", staged(0, "WITH d, count(p) AS n RETURN d.id, n ORDER BY n DESC, d.id LIMIT 9")),
        ("grouped by the last, each found", staged(2, "WITH d, count(d) AS n RETURN d.id, n ORDER BY n DESC, d.id LIMIT 9")),
        ("counted once each", staged(0, "WITH p, count(DISTINCT d) AS n RETURN p.id, n ORDER BY n DESC, p.id LIMIT 9")),
        ("the greatest", staged(0, "WITH p, max(d.id) AS n RETURN p.id, n ORDER BY p.id LIMIT 9")),
    ];
    let own = staged(0, "WITH p, count(d) AS n RETURN p.id, n ORDER BY n DESC, p.id LIMIT 9");
    hold(&load, "interp.pipeline ic5 runs", &own, &near);
}

#[test]
fn the_roads_of_one_schemas_names() {
    let mut load = text(&[
        "CREATE (:Person {id: 1})-[:KNOWS]->(:Person {id: 2, age: 50}) RETURN 1",
        "MATCH (p:Person {id: 1}) CREATE (p)-[:KNOWS]->(:Person {id: 3, age: 20}) RETURN 1",
        "CREATE (:Country {name: 'x'}), (:Country {name: 'y'}), (:Country {name: 'z'}) RETURN 1",
        "MATCH (c:Country) CREATE (:City {name: c.name})-[:IS_PART_OF]->(c) RETURN 1",
        "MATCH (p:Person), (c:City {name: 'z'}) WHERE p.id > 1 CREATE (p)-[:IS_LOCATED_IN]->(c) RETURN 1",
    ]);
    for (id, by, at, lang) in [(1, 2, 10, "x"), (2, 2, 20, "y"), (3, 3, 30, "x"), (4, 3, 30, "y")] {
        load.push(format!(
            "MATCH (p:Person {{id: {by}}}), (c:Country {{name: '{lang}'}}) \
             CREATE (c)<-[:IS_LOCATED_IN]-(:Message {{id: {id}, at: {at}, lang: '{lang}'}})-[:HAS_CREATOR]->(p) RETURN 1"
        ));
    }
    load.push(
        "MATCH (p:Person {id: 2}), (c:Country {name: 'x'}) CREATE (p)-[:WORK_AT {since: 5}]->(o:Company {id: 7}), \
         (o)-[:IS_LOCATED_IN]->(c) RETURN 1"
            .to_string(),
    );
    // A friend of a friend, whose message is not a friend's.
    load.push(
        "MATCH (p:Person {id: 2}) CREATE (p)-[:KNOWS]->(q:Person {id: 8}), \
         (:Message {id: 6, at: 32, lang: 'x'})-[:HAS_CREATOR]->(q) RETURN 1"
            .to_string(),
    );
    let roads = |load: &[String]| {
        let g = graph(load);
        g.set_ic2_ordered(true);
        g.set_ic3_datewindow(true);
        g.set_prelude_hands_on_entities(true);
        g.set_ic11_semijoin(true);
        g
    };
    let g = roads(&load);
    let newest = |more: &str, tie: &str, k: usize| {
        format!(
            "MATCH (p:Person {{id: 1}})-[:KNOWS]-(f:Person)<-[:HAS_CREATOR]-(m:Message) WHERE m.at <= 35{more} \
             RETURN f.id AS f, m.id AS i, m.at AS d ORDER BY d DESC, {tie} LIMIT {k}"
        )
    };
    let merge = "interp.pipeline ic2 ordered merge";
    // Of a label one node has, the person asked for is held to what is asked of them all the same: of
    // somebody who isn't there nobody is a friend, and none of the friends of the one who is.
    run(&g, "MATCH (p:Person {id: 1}) SET p:Asker RETURN 1").expect("a label of one node");
    let of = |id: i64| newest("", "i ASC", 3).replace("(p:Person {id: 1})", &format!("(p:Asker {{id: {id}}})"));
    assert!(alike(&g, "the newest of the one's friends", merge, &of(1)).1, "the premise: the road takes it of a label of one node");
    let (rows, trace) = engram_observe::with_trace(|| run(&g, &of(99)));
    assert_eq!(rows, Ok(Vec::new()), "the friends of somebody else were answered with");
    assert!(trace.counters().contains_key(merge), "the premise: and by the road");
    assert!(alike(&g, "friends' newest", merge, &newest("", "i ASC", 3)).1, "the premise: the road takes its own shape");
    leaves(&g, "a condition on the message", merge, &newest(" AND m.lang = 'x'", "i ASC", 3));
    leaves(&g, "a condition on the friend", merge, &newest(" AND f.age > 30", "i ASC", 3));
    leaves(&g, "a lower date too", merge, &newest(" AND m.at >= 20", "i ASC", 9));
    leaves(&g, "the tie the other way", merge, &newest("", "i DESC", 1));

    let window = |bounds: &str| {
        format!(
            "MATCH (x:Country {{name: 'x'}}), (y:Country {{name: 'y'}}), (p:Person {{id: 1}}) WITH p, x, y LIMIT 1 \
             MATCH (city:City)-[:IS_PART_OF]->(c:Country) WHERE c IN [x, y] WITH p, x, y, collect(city) AS cities \
             MATCH (p)-[:KNOWS*1..2]-(f)-[:IS_LOCATED_IN]->(city) WHERE NOT p = f AND NOT city IN cities \
             WITH DISTINCT f, x, y MATCH (f)<-[:HAS_CREATOR]-(m), (m)-[:IS_LOCATED_IN]->(c) \
             WHERE {bounds} AND c IN [x, y] \
             WITH f, CASE WHEN c = x THEN 1 ELSE 0 END AS mx, CASE WHEN c = y THEN 1 ELSE 0 END AS my \
             WITH f, sum(mx) AS xs, sum(my) AS ys WHERE xs > 0 AND ys > 0 \
             RETURN f.id AS f, xs, ys ORDER BY xs + ys DESC, f ASC LIMIT 20"
        )
    };
    let dated = "interp.pipeline ic3 datewindow";
    assert!(alike(&g, "a window", dated, &window("30 > m.at >= 10")).1, "the premise: the road takes a window");
    leaves(&g, "two lower bounds", dated, &window("m.at >= 15 AND m.at >= 5 AND m.at < 99"));

    let employed = "MATCH (p:Person {id: 1})-[:KNOWS*1..2]-(f:Person) WHERE NOT p = f WITH DISTINCT f \
         MATCH (f)-[w:WORK_AT]->(o:Company)-[:IS_LOCATED_IN]->(:Country {name: 'x'}) WHERE w.since < 9 \
         RETURN f.id AS i, o.id AS j ORDER BY i, j LIMIT 9";
    let semijoin = "interp.pipeline ic11 semijoin";
    assert!(alike(&g, "employers in a country", semijoin, employed).1, "the premise: the road takes its own shape");

    load.push(
        "MATCH (a:Person {id: 2}), (b:Person {id: 3}) \
         CREATE (m:Message {id: 5, at: 35}), (m)-[:HAS_CREATOR]->(a), (m)-[:HAS_CREATOR]->(b) RETURN 1"
            .to_string(),
    );
    load.push("MATCH (o:Company), (c:Country {name: 'x'}) CREATE (o)-[:IS_LOCATED_IN]->(c) RETURN 1".to_string());
    let g = roads(&load);
    leaves(&g, "a message with two creators, its rows alike", merge, &newest("", "i ASC", 2).replace("f.id AS f, ", ""));
    leaves(&g, "a company twice in the country", semijoin, employed);

    load.truncate(load.len() - 2);
    load.push(
        "CREATE (:Person {id: 1, nr: 2})-[:KNOWS]->(:Person {id: 9})<-[:HAS_CREATOR]-(:Message {id: 7, at: 5}) RETURN 1"
            .to_string(),
    );
    let numbered = newest("", "i ASC", 9).replace("f.id AS f", "p.nr AS f");
    leaves(&roads(&load), "two people of one id", merge, &numbered);
}

/// One name for both ends asks for one node: two maps that find two nodes find none, however the
/// path between them runs.
#[test]
fn a_shortest_path_of_one_name_is_of_one_node() {
    let g = graph(&text(&[
        "UNWIND range(1, 3) AS i CREATE (:U {id: i}) RETURN 1",
        "MATCH (a:U), (b:U) WHERE b.id = a.id + 1 CREATE (a)-[:F]->(b) RETURN 1",
    ]));
    let int = Value::Int;
    for (case, q, want) in [
        ("two names", "MATCH p = shortestPath((x:U {id: 1})-[:F*]->(y:U {id: 3})) RETURN length(p) AS n", vec![vec![int(2)]]),
        ("one name", "MATCH p = shortestPath((x:U {id: 1})-[:F*]->(x:U {id: 3})) RETURN length(p) AS n", vec![]),
        ("one name, bounded", "MATCH shortestPath((x:U {id: 1})-[:F*..5]->(x:U {id: 3})) RETURN x.id AS n", vec![]),
        ("one name, either way", "MATCH p = shortestPath((x:U {id: 3})-[:F*]-(x:U {id: 1})) RETURN length(p) AS n", vec![]),
        ("one name, OPTIONAL", "OPTIONAL MATCH p = shortestPath((x:U {id: 1})-[:F*]->(x:U {id: 3})) RETURN length(p) AS n", vec![vec![Value::Null]]),
        ("one name, all of them", "MATCH p = allShortestPaths((x:U {id: 1})-[:F*]->(x:U {id: 3})) RETURN length(p) AS n", vec![]),
    ] {
        for roads in [false, true] {
            g.set_columnar_scans(roads);
            assert_eq!(run(&g, q), Ok(want.clone()), "{case}: one name was two nodes, roads {roads}\n{q}");
        }
    }
}

/// A page over a count holds the groups that found something: one that found nothing isn't on it,
/// and takes no place there.
#[test]
fn a_page_over_a_count_is_of_the_groups_there_are() {
    let g = graph(&text(&[
        "UNWIND range(1, 6) AS i CREATE (:U {id: i}) RETURN 1",
        // 1 and 3 have none; 2 has two, 4, 5 and 6 have one each.
        "MATCH (a:U), (b:U) WHERE [a.id, b.id] IN [[2, 1], [2, 3], [4, 1], [5, 1], [6, 1]] CREATE (a)-[:F]->(b) RETURN 1",
    ]));
    let int = Value::Int;
    let row = |id: i64, n: i64| vec![int(id), int(n)];
    let folded = "interp.chain count folded into its projection";
    let plain = "MATCH (a:U) MATCH (a)-[:F]->(b) WITH a, count(b) AS n";
    let first = "MATCH (a:U) WITH a MATCH (a)-[:F]->(b) WITH a.id AS i, count(*) AS n";
    let optional = "MATCH (a:U) OPTIONAL MATCH (a)-[:F]->(b) WITH a, count(b) AS n";
    for (case, q, folds, want) in [
        ("no page", format!("{plain} RETURN a.id AS i, n ORDER BY i"), true, vec![row(2, 2), row(4, 1), row(5, 1), row(6, 1)]),
        ("the first two", format!("{plain} ORDER BY a.id LIMIT 2 RETURN a.id AS i, n ORDER BY i"), false, vec![row(2, 2), row(4, 1)]),
        ("past the first", format!("{plain} ORDER BY a.id SKIP 1 RETURN a.id AS i, n ORDER BY i"), false, vec![row(4, 1), row(5, 1), row(6, 1)]),
        ("a page further on", format!("{plain} ORDER BY a.id SKIP 1 LIMIT 2 RETURN a.id AS i, n ORDER BY i"), false, vec![row(4, 1), row(5, 1)]),
        ("the fewest", format!("{plain} ORDER BY n, a.id LIMIT 2 RETURN a.id AS i, n ORDER BY i"), false, vec![row(4, 1), row(5, 1)]),
        ("the most", format!("{plain} ORDER BY n DESC, a.id LIMIT 5 RETURN a.id AS i, n ORDER BY i"), false, vec![row(2, 2), row(4, 1), row(5, 1), row(6, 1)]),
        ("a value as its key", format!("{first} ORDER BY i LIMIT 3 RETURN i, n ORDER BY i"), false, vec![row(2, 2), row(4, 1), row(5, 1)]),
        ("a condition past the page", format!("{plain} ORDER BY a.id LIMIT 3 WHERE n < 2 RETURN a.id AS i, n ORDER BY i"), false, vec![row(4, 1), row(5, 1)]),
        ("OPTIONAL, its page", format!("{optional} ORDER BY a.id LIMIT 3 RETURN a.id AS i, n ORDER BY i"), true, vec![row(1, 0), row(2, 2), row(3, 0)]),
    ] {
        for roads in [false, true] {
            g.set_columnar_scans(roads);
            let (rows, trace) = engram_observe::with_trace(|| run(&g, &q));
            assert_eq!(rows, Ok(want.clone()), "{case}: a group of none took a place on the page, roads {roads}\n{q}");
            if !roads {
                let did = trace.counters().get(folded).is_some_and(|n| *n > 0);
                assert_eq!(did, folds, "{case}: folded or not\n{q}");
            }
        }
    }
}

/// A hop to an end that is null joins nothing, and what is written over it writes nothing. The
/// start is left alone, so the hop is driven from its relationships.
#[test]
fn a_hop_to_an_end_that_is_null_joins_nothing() {
    let load = text(&[
        "UNWIND range(1, 4) AS i CREATE (:U {id: i}) RETURN 1",
        // 3 and 4 have none.
        "MATCH (a:U), (b:U) WHERE [a.id, b.id] IN [[1, 2], [2, 3], [1, 3]] CREATE (a)-[:F {w: 1}]->(b) RETURN 1",
    ]);
    let int = Value::Int;
    let one = |v: Value| vec![vec![v]];
    let none = "OPTIONAL MATCH (a:U {id: 4})-[:F]->(y)";
    let some = "OPTIONAL MATCH (a:U {id: 2})-[:F]->(y)";
    let mut wrong = Vec::new();
    for (case, q, want) in [
        ("a list", format!("{none} RETURN size([(q)-[:F]->(y) | q.id]) AS n"), one(int(0))),
        ("a list, its condition", format!("{none} RETURN size([(q)-[:F]->(y) WHERE q.id > 0 | q.id]) AS n"), one(int(0))),
        ("a list, the other way", format!("{none} RETURN size([(q)<-[:F]-(y) | q.id]) AS n"), one(int(0))),
        ("a list, either way", format!("{none} RETURN size([(q)-[:F]-(y) | q.id]) AS n"), one(int(0))),
        ("a list, a label", format!("{none} RETURN size([(q)-[:F]->(y:U) | q.id]) AS n"), one(int(0))),
        ("a list, the end first", format!("{none} RETURN size([(y)<-[:F]-(q) | q.id]) AS n"), one(int(0))),
        ("a list, an end", format!("{some} RETURN size([(q)-[:F]->(y) | q.id]) AS n"), one(int(2))),
        ("COUNT", format!("{none} RETURN COUNT {{ (q)-[:F]->(y) }} AS n"), one(int(0))),
        ("COUNT, its condition", format!("{none} RETURN COUNT {{ (q)-[:F]->(y) WHERE q.id > 0 }} AS n"), one(int(0))),
        ("EXISTS", format!("{none} RETURN EXISTS {{ (q)-[:F]->(y) }} AS n"), one(Value::Bool(false))),
        ("EXISTS, its condition", format!("{none} RETURN EXISTS {{ (q)-[:F]->(y) WHERE q.id > 0 }} AS n"), one(Value::Bool(false))),
        ("a MATCH", format!("{none} MATCH (q)-[:F]->(y) RETURN q.id AS n"), vec![]),
        ("a MATCH, its relationship", format!("{none} WITH y MATCH (q)-[r:F]->(y) RETURN r.w AS n"), vec![]),
        ("a MATCH, counted", format!("{none} MATCH (q)-[:F]->(y) RETURN count(*) AS n"), one(int(0))),
        ("a MATCH, an end", format!("{some} MATCH (q)-[:F]->(y) RETURN count(*) AS n"), one(int(2))),
        ("OPTIONAL", format!("{none} OPTIONAL MATCH (q)-[:F]->(y) RETURN q.id AS n"), one(Value::Null)),
        ("no OPTIONAL MATCH", "WITH head([]) AS y RETURN size([(q)-[:F]->(y) | q.id]) AS n".to_string(), one(int(0))),
    ] {
        for roads in [false, true] {
            let g = graph(&load);
            g.set_columnar_scans(roads);
            let rows = run(&g, &q);
            if rows != Ok(want.clone()) {
                wrong.push(format!("{case}: roads {roads}: {rows:?}, for {want:?}"));
            }
        }
    }
    // What is written over it: three relationships before, none of them touched.
    for (case, q, left, set) in [
        ("DELETE", format!("{none} MATCH (q)-[r:F]->(y) DELETE r"), 3, 0),
        ("DELETE past a WITH", format!("{none} WITH y MATCH (q)-[r:F]->(y) DELETE r"), 3, 0),
        ("SET", format!("{none} MATCH (q)-[r:F]->(y) SET r.x = 1"), 3, 0),
        ("SET, either way", format!("{none} MATCH (q)-[r:F]-(y) SET r.x = 1"), 3, 0),
        ("DELETE, an end", format!("{some} MATCH (q)-[r:F]->(y) DELETE r"), 1, 0),
        ("SET, an end", format!("{some} MATCH (q)-[r:F]->(y) SET r.x = 1"), 3, 2),
    ] {
        for roads in [false, true] {
            let g = graph(&load);
            g.set_columnar_scans(roads);
            let wrote = run(&g, &q).map(|_| ());
            let after = run(&g, "MATCH ()-[r:F]->() RETURN count(r) AS n, count(r.x) AS x");
            if wrote != Ok(()) || after != Ok(vec![vec![int(left), int(set)]]) {
                wrong.push(format!("{case}: roads {roads}: {wrote:?}, left {after:?}, for {left} and {set}"));
            }
        }
    }
    assert!(wrong.is_empty(), "a null end was any end:\n{}", wrong.join("\n"));
}

/// What a statement leaves: the nodes, those of them with an `x`, the relationships, those with one.
fn left(g: &Graph) -> Vec<i64> {
    ["MATCH (n) RETURN count(n) AS n, count(n.x) AS x", "MATCH ()-[r]->() RETURN count(r) AS n, count(r.x) AS x"]
        .into_iter()
        .flat_map(|q| run(g, q).unwrap_or_else(|e| panic!("`{q}`: {e}")).remove(0))
        .map(|v| match v {
            Value::Int(n) => n,
            other => panic!("a count of {other:?}"),
        })
        .collect()
}

/// A write over a hop with an end that is no node leaves the graph as it was, wherever the end
/// comes from, on whichever side it stands, and whatever is written.
#[test]
fn a_write_over_a_hop_to_no_node_writes_nothing() {
    let load = text(&[
        "UNWIND range(1, 4) AS i CREATE (:U {id: i}) RETURN 1",
        "MATCH (a:U), (b:U) WHERE [a.id, b.id] IN [[1, 2], [2, 3], [1, 3]] CREATE (a)-[:F {w: 1}]->(b) RETURN 1",
    ]);
    let mut wrong = Vec::new();
    let mut asked = 0;
    for (from, first, null) in [
        ("an OPTIONAL MATCH", "OPTIONAL MATCH (a:U {id: 4})-[:F]->(y) WITH y", true),
        ("a null", "WITH null AS y", true),
        ("a missing key", "WITH {a: 1}.b AS y", true),
        ("a parameter", "WITH $y AS y", true),
        ("an empty list's head", "WITH head([]) AS y", true),
        ("a number", "WITH head([7]) AS y", false),
        ("a list", "WITH head([[7]]) AS y", false),
        ("a relationship", "MATCH (:U {id: 1})-[y:F]->(:U {id: 2}) WITH y", false),
    ] {
        for hop in ["(q)-[r:F]->(y)", "(q)<-[r:F]-(y)", "(q)-[r:F]-(y)", "(y)-[r:F]->(q)", "(y)<-[r:F]-(q)", "(y)-[r:F]-(q)", "(q)-[r]->(y)"] {
            for optional in ["", "OPTIONAL "] {
                for write in ["DELETE r", "DETACH DELETE q", "SET r.x = 1", "SET q.x = 1", "REMOVE r.w", "FOREACH (n IN [q] | SET n.x = 1)"] {
                    for roads in [false, true] {
                        let g = graph(&load);
                        g.set_columnar_scans(roads);
                        let q = format!("{first} {optional}MATCH {hop} {write}");
                        let parsed = match parse_statement(&q) {
                            Ok(parsed) => parsed,
                            Err(e) if null => panic!("`{q}`: {e}"),
                            // Known by its text for no node: refused, and right.
                            Err(_) => continue,
                        };
                        let wrote = run_query(&g, &parsed, BTreeMap::from([("y".to_string(), Value::Null)]));
                        asked += 1;
                        let after = left(&g);
                        let kept = run(&g, "MATCH ()-[r:F]->() RETURN count(r.w) AS n") == Ok(vec![vec![Value::Int(3)]]);
                        // A null is no error; a value that is no node may be one.
                        if after != [4, 0, 3, 0] || !kept || (null && wrote.is_err()) {
                            wrong.push(format!("{from}: roads {roads}: `{q}`: {:?}, left {after:?}", wrote.err()));
                        }
                    }
                }
            }
        }
    }
    assert!(asked > 800, "{asked} asked");
    assert!(wrong.is_empty(), "{} of {asked} wrote over no node:\n{}", wrong.len(), wrong.join("\n"));
}

/// An end deleted earlier in the statement is that end still, and joins nothing.
#[test]
fn a_hop_to_an_end_the_statement_deleted_joins_nothing() {
    let load = text(&[
        "UNWIND range(1, 4) AS i CREATE (:U {id: i}) RETURN 1",
        "MATCH (a:U), (b:U) WHERE [a.id, b.id] IN [[1, 2], [2, 3], [1, 3]] CREATE (a)-[:F {w: 1}]->(b) RETURN 1",
    ]);
    for hop in ["(q)-[r:F]->(y)", "(q)-[r:F]-(y)", "(y)<-[r:F]-(q)"] {
        for write in ["DELETE r", "DETACH DELETE q", "SET r.x = 1", "SET q.x = 1"] {
            for roads in [false, true] {
                let g = graph(&load);
                g.set_columnar_scans(roads);
                let q = format!("MATCH (y:U {{id: 3}}) DETACH DELETE y WITH y MATCH {hop} {write}");
                let wrote = run(&g, &q);
                let after = left(&g);
                // The node and its two relationships are gone, and nothing else; or it is
                // refused, and all of it stands.
                let want: &[i64] = if wrote.is_ok() { &[3, 0, 1, 0] } else { &[4, 0, 3, 0] };
                assert_eq!(after, want, "roads {roads}: `{q}`: {wrote:?}");
            }
        }
    }
}

/// A relationship list, an end of a shortest path and a value a path starts from, each bound to a
/// null before: none of them is looked for again, and what is written over them writes nothing.
#[test]
fn what_is_bound_to_a_null_is_not_looked_for() {
    let load = text(&[
        "UNWIND range(1, 4) AS i CREATE (:U {id: i}) RETURN 1",
        "MATCH (a:U), (b:U) WHERE [a.id, b.id] IN [[1, 2], [2, 3], [1, 3]] CREATE (a)-[:F {w: 1}]->(b) RETURN 1",
    ]);
    let one = |v: Value| vec![vec![v]];
    let zero = one(Value::Int(0));
    let list = "OPTIONAL MATCH (:U {id: 4})-[rs:F*1..2]->()";
    let end = "OPTIONAL MATCH (:U {id: 4})-[:F]->(y)";
    let nick = "MATCH (a:U {id: 4}) WITH a.nick AS y";
    let none = "OPTIONAL MATCH (:U {id: 4})-[r:F]->() WITH collect(r) AS rs";
    let mut wrong = Vec::new();
    for (case, q, want) in [
        ("a list", format!("{list} MATCH (x)-[rs*1..2]->(z) RETURN count(*) AS n"), zero.clone()),
        ("a list, its type", format!("{list} MATCH (x)-[rs:F*1..2]->(z) RETURN count(*) AS n"), zero.clone()),
        ("a list, a null", "WITH null AS rs MATCH (x)-[rs:F*]->(z) RETURN count(*) AS n".to_string(), zero.clone()),
        ("a list, a bound start", format!("{list} MATCH (x:U {{id: 1}}) MATCH (x)-[rs*1..2]->(z) RETURN count(*) AS n"), zero.clone()),
        ("a list, OPTIONAL", format!("{list} OPTIONAL MATCH (x)-[rs*1..2]->(z) RETURN x.id AS n"), one(Value::Null)),
        ("a list, in a list", format!("{list} RETURN size([(x)-[rs*1..2]->(z) | 1]) AS n"), zero.clone()),
        ("a list, COUNT", format!("{list} RETURN COUNT {{ (x)-[rs*1..2]->(z) }} AS n"), zero.clone()),
        ("a list of none", format!("{none} MATCH (x)-[rs*]->(z) RETURN count(*) AS n"), zero.clone()),
        ("a list past its bounds", "MATCH (:U {id: 1})-[rs:F*2..2]->() MATCH (x)-[rs*1..1]->(z) RETURN count(*) AS n".to_string(), zero.clone()),
        ("a list short of its bounds", "MATCH (:U {id: 1})-[rs:F*2..2]->() MATCH (x)-[rs*3..5]->(z) RETURN count(*) AS n".to_string(), zero.clone()),
        ("all of them, no bound", format!("{end} MATCH p = allShortestPaths((a:U {{id: 1}})-[:F*]->(y:U {{id: 3}})) RETURN count(p) AS n"), zero.clone()),
        ("a list there is", "MATCH (:U {id: 1})-[rs:F*2..2]->() MATCH (x)-[rs*]->(z) RETURN count(*) AS n".to_string(), one(Value::Int(1))),
        ("a shortest path's end", format!("{end} MATCH p = shortestPath((a:U {{id: 1}})-[:F*..5]->(y:U {{id: 3}})) RETURN count(p) AS n"), zero.clone()),
        ("a shortest path's start", format!("{end} MATCH p = shortestPath((y:U {{id: 1}})-[:F*..5]->(b:U {{id: 3}})) RETURN count(p) AS n"), zero.clone()),
        ("all of them, the end", format!("{end} MATCH p = allShortestPaths((a:U {{id: 1}})-[:F*..5]->(y:U {{id: 3}})) RETURN count(p) AS n"), zero.clone()),
        ("a shortest path's list", "WITH null AS rs MATCH p = shortestPath((a:U {id: 1})-[rs:F*..5]->(b:U {id: 3})) RETURN count(p) AS n".to_string(), zero.clone()),
        ("a shortest path, OPTIONAL", format!("{end} OPTIONAL MATCH p = shortestPath((a:U {{id: 1}})-[:F*..5]->(y:U {{id: 3}})) RETURN length(p) AS n"), one(Value::Null)),
        ("a shortest path there is", "MATCH (y:U {id: 3}) MATCH p = shortestPath((a:U {id: 1})-[:F*..5]->(y:U {id: 3})) RETURN length(p) AS n".to_string(), one(Value::Int(1))),
        ("a value's name", format!("{nick} MATCH (y:U) RETURN count(*) AS n"), zero.clone()),
        ("a value's name, a hop", format!("{nick} MATCH (y:U)-[:F]->(b) RETURN count(*) AS n"), zero.clone()),
        ("a value's name, a hop's rows", format!("{nick} MATCH (y:U)-[:F]->(b:U) RETURN b.id AS n ORDER BY n"), vec![]),
        ("a value read, a name of its own", "MATCH (a:U {id: 2}) WITH a.id AS y MATCH (x:U)-[:F]->(b) WHERE b.id = y RETURN count(*) AS n".to_string(), one(Value::Int(1))),
    ] {
        for roads in [false, true] {
            let g = graph(&load);
            g.set_columnar_scans(roads);
            let rows = run(&g, &q);
            if rows != Ok(want.clone()) {
                wrong.push(format!("{case}: roads {roads}: {rows:?}, for {want:?}"));
            }
        }
    }
    for (case, q) in [
        ("DELETE over a list", format!("{list} MATCH (x)-[rs*1..2]->(z) FOREACH (r IN rs | DELETE r)")),
        ("DETACH DELETE over a list of none", format!("{none} MATCH (x)-[rs*]->(z) DETACH DELETE x")),
        ("SET over a list", format!("{list} MATCH (x)-[rs*1..2]->(z) SET x.x = 1")),
        ("DELETE over a shortest path", format!("{end} MATCH p = shortestPath((a:U {{id: 1}})-[:F*..5]->(y:U {{id: 3}})) FOREACH (r IN relationships(p) | DELETE r)")),
        ("SET over a shortest path", format!("{end} MATCH p = shortestPath((y:U {{id: 1}})-[:F*..5]->(b:U {{id: 3}})) SET b.x = 1")),
        ("SET over a value's name", format!("{nick} MATCH (y:U)-[:F]->(b) SET b.x = 1")),
    ] {
        for roads in [false, true] {
            let g = graph(&load);
            g.set_columnar_scans(roads);
            let wrote = run(&g, &q).map(|_| ());
            let after = left(&g);
            if wrote != Ok(()) || after != [4, 0, 3, 0] {
                wrong.push(format!("{case}: roads {roads}: {wrote:?}, left {after:?}"));
            }
        }
    }
    // A value that is no node may be refused, and is never looked for.
    for (case, q) in [
        ("DELETE over a shortest path to a number", "WITH head([7]) AS y MATCH p = shortestPath((a:U {id: 1})-[:F*..5]->(y:U {id: 3})) FOREACH (r IN relationships(p) | DELETE r)"),
        ("SET over a shortest path from a number", "WITH head([7]) AS y MATCH p = shortestPath((y:U {id: 1})-[:F*..5]->(b:U {id: 3})) SET b.x = 1"),
    ] {
        for roads in [false, true] {
            let g = graph(&load);
            g.set_columnar_scans(roads);
            let wrote = run(&g, q);
            let after = left(&g);
            if after != [4, 0, 3, 0] {
                wrong.push(format!("{case}: roads {roads}: {wrote:?}, left {after:?}"));
            }
        }
    }
    // A path's name is given once.
    for q in [
        "MATCH p = (a:U)-[:F]->(b) MATCH p = (c)-[:F]->(d) RETURN count(*) AS n",
        "WITH null AS p MATCH p = (c)-[:F]->(d) RETURN count(*) AS n",
    ] {
        let g = graph(&load);
        let rows = parse_statement(q).map_err(|e| format!("{e}")).and_then(|s| {
            run_query(&g, &s, BTreeMap::new()).map(|a| a.rows).map_err(|e| format!("{e}"))
        });
        if rows.is_ok() {
            wrong.push(format!("a path's name again: `{q}`: {rows:?}"));
        }
    }
    assert!(wrong.is_empty(), "a null was looked for:\n{}", wrong.join("\n"));
}

/// The first of what an OPTIONAL MATCH found, a null for most rows and a node for one, starts the
/// next: each row keeps its own.
#[test]
fn a_head_that_is_null_for_some_rows_starts_a_hop_for_the_others() {
    let load = text(&[
        "UNWIND range(1, 4) AS i CREATE (:U {id: i}) RETURN 1",
        "MATCH (a:U), (b:U) WHERE [a.id, b.id] IN [[1, 2], [2, 3], [1, 3]] CREATE (a)-[:F {w: 1}]->(b) RETURN 1",
    ]);
    let (int, null) = (Value::Int, Value::Null);
    // Of the four, 1 alone points at 2, and 2 at 3.
    let head = "MATCH (a:U) OPTIONAL MATCH (a)-[:F]->(c:U {id: 2}) WITH a, head(collect(DISTINCT c)) AS c";
    let rows = |d: Value| {
        vec![
            vec![int(1), int(2), d],
            vec![int(2), null.clone(), null.clone()],
            vec![int(3), null.clone(), null.clone()],
            vec![int(4), null.clone(), null.clone()],
        ]
    };
    for roads in [false, true] {
        let g = graph(&load);
        g.set_columnar_scans(roads);
        for (q, want) in [
            (format!("{head} OPTIONAL MATCH (c)-[:F]->(d:U) RETURN a.id AS i, c.id AS j, d.id AS k ORDER BY i"), rows(int(3))),
            (format!("{head} OPTIONAL MATCH (c)-[:F]->(d) RETURN a.id AS i, c.id AS j, d.id AS k ORDER BY i"), rows(int(3))),
            (format!("{head} OPTIONAL MATCH (d)-[:F]->(c) RETURN a.id AS i, c.id AS j, d.id AS k ORDER BY i"), rows(int(1))),
            (format!("{head} OPTIONAL MATCH (c)-[:F]->(d:None) RETURN a.id AS i, c.id AS j, d.id AS k ORDER BY i"), rows(null.clone())),
            (format!("{head} MATCH (c)-[:F]->(d:U) RETURN a.id AS i, c.id AS j, d.id AS k ORDER BY i"), vec![vec![int(1), int(2), int(3)]]),
        ] {
            assert_eq!(run(&g, &q), Ok(want), "roads {roads}\n{q}");
        }
    }
}

/// A node a `CALL` or a clause before hands on is asked for a label that nothing before asked for,
/// and has the ones it has.
#[test]
fn a_label_asked_of_a_node_handed_on_is_the_nodes_own() {
    let load = text(&[
        "UNWIND range(1, 4) AS i CREATE (:U {id: i}) RETURN 1",
        "MATCH (a:U), (b:U) WHERE [a.id, b.id] IN [[1, 2], [2, 3], [1, 3]] CREATE (a)-[:F {w: 1}]->(b) RETURN 1",
        "MATCH (a:U) WHERE a.id IN [2, 3] SET a:V RETURN 1",
    ]);
    let int = Value::Int;
    let n = |v: i64| vec![vec![int(v)]];
    // The pairs a, b: 1 and 2, 1 and 3, 2 and 3; of the bs 2 alone points at one, 3.
    let call = "MATCH (a:U) CALL { WITH a MATCH (a)-[:F]->(b) RETURN b }";
    let arms = "MATCH (a:U) CALL { WITH a MATCH (a)-[:F]->(b) RETURN b UNION WITH a MATCH (a)-[:F]->(b) RETURN b }";
    let mut wrong = Vec::new();
    for (case, q, want) in [
        ("a hop", format!("{call} MATCH (b:V)-[:F]->(z) RETURN a.id AS i, z.id AS k"), vec![vec![int(1), int(3)]]),
        ("a hop, no label", format!("{call} MATCH (b)-[:F]->(z) RETURN a.id AS i, z.id AS k"), vec![vec![int(1), int(3)]]),
        ("a hop, counted", format!("{call} MATCH (b:V)-[:F]->(z) RETURN count(*) AS n"), n(1)),
        ("two arms", format!("{arms} MATCH (b:V)-[:F]->(z) RETURN count(*) AS n"), n(1)),
        ("two labels", format!("{call} MATCH (b:U:V)-[:F]->(z) RETURN count(*) AS n"), n(1)),
        ("a label nobody has", format!("{call} MATCH (b:W)-[:F]->(z) RETURN count(*) AS n"), n(0)),
        ("the node", format!("{call} MATCH (b:V) RETURN count(*) AS n"), n(3)),
        ("a hop's end", format!("{call} MATCH (z)-[:F]->(b:V) RETURN count(*) AS n"), n(5)),
        ("OPTIONAL", format!("{call} OPTIONAL MATCH (b:V)-[:F]->(z) RETURN count(z) AS n"), n(1)),
        ("a walk", format!("{call} MATCH (b:V)-[:F*1..2]->(z) RETURN count(*) AS n"), n(1)),
        ("a WHERE", format!("{call} WITH b WHERE b:V RETURN count(*) AS n"), n(3)),
        ("EXISTS", format!("{call} WITH b WHERE EXISTS {{ (b:V)-[:F]->() }} RETURN count(*) AS n"), n(1)),
        ("a list", format!("{call} RETURN sum(size([(b:V)-[:F]->(z) | z.id])) AS n"), n(1)),
        ("a WITH", "MATCH (a:U) WITH a MATCH (a:V)-[:F]->(z) RETURN count(*) AS n".to_string(), n(1)),
    ] {
        for roads in [false, true] {
            let g = graph(&load);
            g.set_columnar_scans(roads);
            let rows = run(&g, &q);
            if rows != Ok(want.clone()) {
                wrong.push(format!("{case}: roads {roads}: {rows:?}, for {want:?}"));
            }
        }
    }
    for (case, q, want) in [
        ("SET past a WITH", "MATCH (a:U) WITH a MATCH (a:V)-[:F]->(z) SET z.x = 1".to_string(), [4, 1, 3, 0]),
        ("SET past a CALL", format!("{call} MATCH (b:V)-[:F]->(z) SET z.x = 1"), [4, 1, 3, 0]),
        ("DELETE past a CALL", format!("{call} MATCH (b:V)-[r:F]->(z) DELETE r"), [4, 0, 2, 0]),
    ] {
        for roads in [false, true] {
            let g = graph(&load);
            g.set_columnar_scans(roads);
            let wrote = run(&g, &q).map(|_| ());
            let after = left(&g);
            if wrote != Ok(()) || after != want {
                wrong.push(format!("{case}: roads {roads}: {wrote:?}, left {after:?}, for {want:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "a label the node has was not there:\n{}", wrong.join("\n"));
}

/// A relationship list bound before is walked in its own order, whichever end is bound.
#[test]
fn a_bound_list_is_walked_in_its_order_from_either_end() {
    let load = text(&[
        "UNWIND range(1, 4) AS i CREATE (:U {id: i}) RETURN 1",
        "MATCH (a:U), (b:U) WHERE [a.id, b.id] IN [[1, 2], [2, 3], [1, 3]] CREATE (a)-[:F {w: 1}]->(b) RETURN 1",
        "MATCH (a:U {id: 3}), (b:U {id: 4}) CREATE (a)-[:G]->(b), (b)-[:G]->(a) RETURN 1",
    ]);
    let int = Value::Int;
    let mut wrong = Vec::new();
    // The one way of two steps by :F is 1, 2, 3.
    let two = "MATCH (:U {id: 1})-[r:F]->(:U {id: 2})-[s:F]->(a:U {id: 3})";
    for (case, q, want) in [
        ("its order", format!("{two} WITH [r, s] AS e, a MATCH (z)-[e*2..2]->(a) RETURN z.id AS i"), vec![vec![int(1)]]),
        ("the other order", format!("{two} WITH [s, r] AS e, a MATCH (z)-[e*2..2]->(a) RETURN z.id AS i"), vec![]),
        ("its order, a label", format!("{two} WITH [r, s] AS e, a MATCH (z:U)-[e*2..2]->(a) RETURN z.id AS i"), vec![vec![int(1)]]),
        ("its order, a path", format!("{two} WITH [r, s] AS e, a MATCH p = (z)-[e*2..2]->(a) RETURN [n IN nodes(p) | n.id] AS i"), vec![vec![Value::List(vec![int(1), int(2), int(3)].into())]]),
        ("the list as it was", format!("{two} WITH [r, s] AS e, a, s MATCH (z)-[e*2..2]->(a) RETURN e[1] = s AS i"), vec![vec![Value::Bool(true)]]),
        ("there and back", "MATCH (a:U)-[e:G*1..2]->() MATCH (z)-[e*1..2]->(a) RETURN z.id AS i ORDER BY i".to_string(), vec![vec![int(3)], vec![int(4)]]),
        ("one of them", format!("{two} WITH [s] AS e, a MATCH (z)-[e*]->(a) RETURN z.id AS i"), vec![vec![int(2)]]),
    ] {
        for roads in [false, true] {
            let g = graph(&load);
            g.set_columnar_scans(roads);
            let rows = run(&g, &q);
            if rows != Ok(want.clone()) {
                wrong.push(format!("{case}: roads {roads}: {rows:?}, for {want:?}"));
            }
        }
    }
    for roads in [false, true] {
        let g = graph(&load);
        g.set_columnar_scans(roads);
        let wrote = run(&g, &format!("{two} WITH [s, r] AS e, a MATCH (z)-[e*2..2]->(a) DETACH DELETE z")).map(|_| ());
        let after = left(&g);
        if wrote != Ok(()) || after != [4, 0, 5, 0] {
            wrong.push(format!("DETACH DELETE by the other order: roads {roads}: {wrote:?}, left {after:?}"));
        }
    }
    assert!(wrong.is_empty(), "a bound list was walked from its end:\n{}", wrong.join("\n"));
}
