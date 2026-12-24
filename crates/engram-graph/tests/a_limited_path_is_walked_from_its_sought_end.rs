//! A path under a plain LIMIT is walked from the end its map names by an
//! indexed or unique key, whatever its name or its length, and each row is
//! given in the written order (ledger L-2729).
//!
//! `MATCH p = (a:C)-[:R*1..2]-(c:C {k: $k}) .. LIMIT 200` was walked from every
//! `:C`: the rule that turns a path to a sought end left a named path and a hop
//! of variable length alone. The oracle here is the same statement with the
//! selective-anchor lever off, which keeps the written direction, and, for one
//! node, the paths worked out by hand.
#![allow(clippy::disallowed_methods)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, take_last_statement_peak};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

use morsel_exec::TestExec;

const TURNED: &str = "interp.path under a limit driven from its sought end";
const READ_WHOLE: &str = "graph.nodes materialised in full";

/// The two columns of the statement in use.
const COLUMNS: &str = "[n IN nodes(path) | {x: n.x, y: n.y, z: n.z}] AS nodes, \
                       [r IN relationships(path) | {type: type(r), p: r.p, q: r.q, s: r.s}] AS edges";
/// The nodes of each path by `k`, and its relationships by `p`.
const NUMBERS: &str = "[n IN nodes(path) | n.k] AS ks, [r IN relationships(path) | r.p] AS ps";

type Rows = Result<Vec<Vec<Value>>, String>;
type Params<'a> = &'a [(&'a str, Value)];
/// Rows in one order, or the refusal.
type Sorted = Result<Vec<String>, String>;

/// The relationships about node 0, each `(from, to)`, its `p` its place from
/// 1: a loop on 0, two from 7 to 0, and nodes two steps off.
const ABOUT_0: [(usize, usize); 10] =
    [(1, 0), (2, 0), (0, 3), (4, 1), (1, 5), (3, 6), (0, 0), (7, 0), (7, 0), (8, 7)];

fn run(g: &Graph, q: &str, params: Params<'_>) -> Rows {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let params = params.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect();
    run_query(g, &parsed, params).map(|r| r.rows).map_err(|e| format!("{e:?}"))
}

fn traced(g: &Graph, q: &str, params: Params<'_>) -> (Rows, BTreeMap<String, u64>) {
    let (rows, trace) = engram_observe::with_trace(|| run(g, q, params));
    (rows, trace.counters().clone())
}

fn ddl(g: &Graph, q: &str) {
    let parsed = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &parsed, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}"));
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

fn node(g: &Graph, labels: &[&str], k: i64) -> u64 {
    let labels: Vec<String> = labels.iter().map(|l| (*l).to_string()).collect();
    let mut m = BTreeMap::new();
    for (name, v) in [("k", k), ("u", k), ("x", 10 * k), ("y", 10 * k + 1), ("z", 10 * k + 2)] {
        m.insert(name.to_string(), Value::Int(v));
    }
    g.create_node(&labels, &m).expect("node")
}

fn rel(g: &Graph, from: (u64, i64), to: u64, p: i64) {
    let mut m = BTreeMap::new();
    for (name, v) in [("p", p), ("q", 2 * p), ("s", 10 * from.1)] {
        m.insert(name.to_string(), Value::Int(v));
    }
    g.create_rel(from.0, "R", to, &m).expect("relationship");
}

/// 200 `:C` by `k` from 0, those from 100 and 1 and 3 `:M` too; the
/// relationships about 0, and a ring of the hundred from 100. A `:D` that 1
/// and 8 point at. The key is indexed, or unique.
fn graph(key: &str) -> (Graph, Vec<u64>) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let ids: Vec<u64> = (0..200i64)
        .map(|k| {
            let labels: &[&str] = if k >= 100 || k == 1 || k == 3 { &["C", "M"] } else { &["C"] };
            node(&g, labels, k)
        })
        .collect();
    let mut p = 0;
    let ring = (100..200).map(|i| (i, 100 + (i - 99) % 100));
    for (from, to) in ABOUT_0.into_iter().chain(ring) {
        p += 1;
        rel(&g, (ids[from], from as i64), ids[to], p);
    }
    let d = node(&g, &["D"], 1);
    for from in [1, 8] {
        g.create_rel(ids[from], "S", d, &BTreeMap::new()).expect("relationship");
    }
    ddl(&g, "CREATE INDEX d_k FOR (n:D) ON (n.k)");
    match key {
        "indexed" => ddl(&g, "CREATE INDEX c_k FOR (n:C) ON (n.k)"),
        "unique" => ddl(&g, "CREATE CONSTRAINT c_k FOR (n:C) REQUIRE n.k IS UNIQUE"),
        other => panic!("no key {other}"),
    }
    (g, ids)
}

/// The rows in one order, to compare as a multiset.
fn in_order(rows: Rows) -> Sorted {
    rows.map(|rows| {
        let mut out: Vec<String> = rows.iter().map(|r| format!("{r:?}")).collect();
        out.sort();
        out
    })
}

/// The statement turned and as written, each as a multiset of rows, and how
/// often a path of it was turned.
fn both(g: &Graph, q: &str, params: Params<'_>) -> (Sorted, Sorted, u64) {
    let (turned, c) = traced(g, q, params);
    g.set_selective_anchor(false);
    let (written, off) = traced(g, q, params);
    g.set_selective_anchor(true);
    assert_eq!(count(&off, TURNED), 0, "`{q}` was turned with the lever off");
    (in_order(turned), in_order(written), count(&c, TURNED))
}

/// `q`, whose LIMIT is above its rows, turned, answers what it answers as
/// written. The rows.
fn turned_alike(g: &Graph, q: &str, params: Params<'_>, what: &str) -> Vec<String> {
    let (turned, written, n) = both(g, q, params);
    assert_eq!(turned, written, "{what}: turned and as written answer apart: `{q}`");
    assert_eq!(n, 1, "{what}: not turned: `{q}`");
    turned.unwrap_or_else(|e| panic!("{what}: `{q}`: {e}"))
}

fn ints(list: &[i64]) -> Value {
    Value::List(list.iter().map(|i| Value::Int(*i)).collect::<Vec<_>>().into())
}

fn k(v: i64) -> [(&'static str, Value); 1] {
    [("k", Value::Int(v))]
}

/// Every path of one or two steps into 0, worked out from `ABOUT_0`: no
/// relationship twice, and in the written order, the sought node last.
#[test]
fn every_path_into_a_node_is_given_in_the_written_order() {
    let want: [(&[i64], &[i64]); 12] = [
        (&[1, 0], &[1]),
        (&[2, 0], &[2]),
        (&[0, 0], &[7]),
        (&[7, 0], &[8]),
        (&[7, 0], &[9]),
        (&[4, 1, 0], &[4, 1]),
        (&[8, 7, 0], &[10, 8]),
        (&[8, 7, 0], &[10, 9]),
        (&[1, 0, 0], &[1, 7]),
        (&[2, 0, 0], &[2, 7]),
        (&[7, 0, 0], &[8, 7]),
        (&[7, 0, 0], &[9, 7]),
    ];
    let want: Vec<Vec<Value>> = want.iter().map(|(ks, ps)| vec![ints(ks), ints(ps)]).collect();
    let want = in_order(Ok(want));
    let q = format!("MATCH path = (a:C)-[:R*1..2]->(c:C {{k: $k}}) RETURN {NUMBERS} LIMIT 200");
    for key in ["indexed", "unique"] {
        let (g, _) = graph(key);
        let (rows, c) = traced(&g, &q, &k(0));
        assert_eq!(in_order(rows), want, "the paths worked out by hand, the key {key}");
        assert_eq!(count(&c, TURNED), 1, "not turned, the key {key}: {c:#?}");
    }
}

/// The statement in use: its two lists of maps, whichever way its arrow goes.
#[test]
fn the_statement_in_use_answers_as_written() {
    let (g, _) = graph("indexed");
    for hop in ["-[:R*1..2]-", "-[:R*1..2]->", "<-[:R*1..2]-"] {
        let q = format!("MATCH path = (a:C){hop}(c:C {{k: $k}}) RETURN {COLUMNS} LIMIT 200");
        for key in [0, 7, 150] {
            let rows = turned_alike(&g, &q, &k(key), hop);
            assert!(!rows.is_empty(), "{hop} into {key} finds paths");
        }
    }
}

/// Three directions, lengths that begin at none, one and two, and a start of
/// the end's label or of another: with `*0..` the sought node is a path of no
/// step only where it has the start's label.
#[test]
fn each_direction_and_length_gives_the_same_paths_turned() {
    let (g, _) = graph("indexed");
    for label in ["C", "M"] {
        for (left, right) in [("-", "-"), ("-", "->"), ("<-", "-")] {
            for length in ["*1..2", "*0..2", "*2..3", "*0..0"] {
                let q = format!(
                    "MATCH path = (a:{label}){left}[:R{length}]{right}(c:C {{k: $k}}) RETURN {NUMBERS} LIMIT 100000"
                );
                for key in [0, 3, 7, 150] {
                    let rows = turned_alike(&g, &q, &k(key), &format!("the start's label {label}"));
                    let alone = format!("{:?}", vec![ints(&[key]), ints(&[])]);
                    let begins = length.starts_with("*0") && (label == "C" || key == 3 || key == 150);
                    assert_eq!(rows.contains(&alone), begins, "a path of no step: `{q}`, {key}");
                }
            }
        }
    }
}

/// Paths of several hops, a list of relationships by name, a named path of one
/// hop, ends with more than one key, and what reads the path's order.
#[test]
fn what_reads_the_path_reads_it_as_written() {
    let (g, _) = graph("indexed");
    let all = "LIMIT 100000";
    for (what, q) in [
        ("a list by name", format!("MATCH path = (a:C)-[rs:R*1..2]->(c:C {{k: $k}}) RETURN [r IN rs | r.p] AS ps, rs[0].p AS first, a.k AS a {all}")),
        ("one hop", format!("MATCH path = (a:C)-[r:R]->(c:C {{k: $k}}) RETURN {NUMBERS}, r.p AS p {all}")),
        ("two hops", format!("MATCH path = (a:C)-[r:R]-(b)-[rs:R*1..2]-(c:C {{k: $k}}) RETURN {NUMBERS}, r.p AS p, b.k AS b, [x IN rs | x.p] AS xs {all}")),
        ("the start of each", format!("MATCH path = (a:C)-[:R*1..2]->(c:C {{k: $k}}) RETURN [r IN relationships(path) | startNode(r).k] AS s, [r IN relationships(path) | endNode(r).k] AS e, length(path) AS n {all}")),
        ("the first node", format!("MATCH path = (a:C)-[:R*1..2]-(c:C {{k: $k}}) WHERE nodes(path)[0].k > 1 RETURN {NUMBERS} {all}")),
        ("the last node", format!("MATCH path = (a:C)-[:R*1..2]-(c:C {{k: $k}}) WHERE nodes(path)[length(path)].k = $k RETURN {NUMBERS} {all}")),
        ("the length", format!("MATCH path = (a:C)-[:R*1..2]-(c:C {{k: $k}}) WHERE length(path) = 2 RETURN {NUMBERS} {all}")),
        ("every relationship", format!("MATCH path = (a:C)-[rs:R*1..2]-(c:C {{k: $k}}) WHERE all(r IN rs WHERE r.p <> 7) RETURN {NUMBERS} {all}")),
        ("the written start", format!("MATCH path = (a:C)-[:R*1..2]-(c:C {{k: $k}}) WHERE a.k <> 7 RETURN {NUMBERS} {all}")),
        ("the sought end", format!("MATCH path = (a:C)-[:R*1..2]-(c:C {{k: $k}}) WHERE c.x = 0 RETURN {NUMBERS} {all}")),
        ("both ends", format!("MATCH path = (a:C)-[:R*1..2]-(c:C {{k: $k}}) WHERE a.k <= c.k + 2 RETURN {NUMBERS}, a.k AS a, c.k AS c {all}")),
        ("two keys, one without an index, first", format!("MATCH path = (a:C)-[:R*1..2]-(c:C {{u: 0, k: $k}}) RETURN {NUMBERS} {all}")),
        ("two keys, one without an index, last", format!("MATCH path = (a:C)-[:R*1..2]-(c:C {{k: $k, u: 0}}) RETURN {NUMBERS} {all}")),
        ("no label at the start", format!("MATCH path = (a)-[:R*1..2]-(c:C {{k: $k}}) RETURN {NUMBERS} {all}")),
    ] {
        let rows = turned_alike(&g, &q, &k(0), what);
        assert!(!rows.is_empty(), "{what}: finds paths: `{q}`");
    }
    // The end's other key is asked as well.
    let q = format!("MATCH path = (a:C)-[:R*1..2]-(c:C {{u: 5, k: $k}}) RETURN {NUMBERS} {all}");
    assert_eq!(turned_alike(&g, &q, &k(0), "a key that isn't its node's"), Vec::<String>::new());
    // Without a name, whichever plan takes it.
    let q = format!("MATCH (a:C)-[rs:R*1..2]-(c:C {{k: $k}}) RETURN a.k AS a, [r IN rs | r.p] AS ps {all}");
    let (turned, written, _) = both(&g, &q, &k(0));
    assert_eq!(turned, written, "`{q}`");
}

/// Under the rows, at them and over them, by a parameter, with a SKIP: as many
/// rows as there are to have, each one of the whole answer's, none twice.
#[test]
fn a_limit_keeps_as_many_rows_of_the_whole_answer() {
    let (g, _) = graph("indexed");
    let path = "MATCH path = (a:C)-[:R*1..2]->(c:C {k: $k})";
    let whole = turned_alike(&g, &format!("{path} RETURN {NUMBERS} LIMIT 1000"), &k(0), "the whole answer");
    assert_eq!(whole.len(), 12);
    let of_it: BTreeSet<&String> = whole.iter().collect();
    assert_eq!(of_it.len(), 12, "no path twice");
    for (skip, limit) in [(0, 0), (0, 1), (0, 11), (0, 12), (0, 13), (3, 4), (3, 9), (3, 10), (11, 5), (12, 5), (100, 5)] {
        let q = format!("{path} RETURN {NUMBERS} SKIP $s LIMIT $n");
        let params = [("k", Value::Int(0)), ("s", Value::Int(skip)), ("n", Value::Int(limit))];
        let (rows, c) = traced(&g, &q, &params);
        let rows = in_order(rows).unwrap_or_else(|e| panic!("SKIP {skip} LIMIT {limit}: {e}"));
        assert_eq!(rows.len() as i64, (12 - skip).clamp(0, limit), "SKIP {skip} LIMIT {limit}");
        assert!(rows.iter().all(|r| of_it.contains(r)), "SKIP {skip} LIMIT {limit}: a row the answer hasn't");
        assert_eq!(rows.iter().collect::<BTreeSet<_>>().len(), rows.len(), "SKIP {skip} LIMIT {limit}: a row twice");
        if limit > 0 {
            assert_eq!(count(&c, TURNED), 1, "SKIP {skip} LIMIT {limit}: not turned");
        }
    }
}

/// The walk reads what is about the sought node, and none of the rest of the
/// label. A key no node has, and a null, read no node at all.
#[test]
fn only_what_is_about_the_sought_node_is_read() {
    let q = format!("MATCH path = (a:C)-[:R*1..2]-(c:C {{k: $k}}) RETURN {COLUMNS} LIMIT 200");
    for key in ["indexed", "unique"] {
        let (g, _) = graph(key);
        // The first seek may read the label to build its index.
        run(&g, &q, &k(0)).expect("answers");
        for (what, sought, most) in [
            ("a key of a node", Value::Int(0), 60),
            ("a key of none", Value::Int(9_999), 0),
            ("a null", Value::Null, 0),
        ] {
            let params = [("k", sought)];
            let (rows, c) = traced(&g, &q, &params);
            assert_eq!(rows.expect("answers").is_empty(), most == 0, "{what}, {key}");
            assert_eq!(count(&c, TURNED), 1, "{what}, {key}: not turned");
            let read = count(&c, READ_WHOLE);
            assert!(read <= most, "{what}, {key}: {read} nodes read whole: {c:#?}");
            // The control: as written, every start is read whole.
            g.set_selective_anchor(false);
            let (_, c) = traced(&g, &q, &params);
            g.set_selective_anchor(true);
            assert!(count(&c, READ_WHOLE) >= 200, "{what}, {key}: the written walk read less: {c:#?}");
        }
    }
}

/// What the turn is not for keeps the written direction, and its answer.
#[test]
fn what_the_turn_is_not_for_is_walked_as_written() {
    let (g, _) = graph("indexed");
    for (what, q) in [
        ("an order", format!("MATCH path = (a:C)-[:R*1..2]-(c:C {{k: $k}}) RETURN {NUMBERS} ORDER BY ps LIMIT 3")),
        ("a DISTINCT", format!("MATCH path = (a:C)-[:R*1..2]-(c:C {{k: $k}}) RETURN DISTINCT {NUMBERS} LIMIT 100000")),
        ("a count", "MATCH path = (a:C)-[:R*1..2]-(c:C {k: $k}) RETURN count(path) AS n LIMIT 5".to_string()),
        ("no limit", format!("MATCH path = (a:C)-[:R*1..2]-(c:C {{k: $k}}) RETURN {NUMBERS}")),
        ("a key without an index", format!("MATCH path = (a:C)-[:R*1..2]-(c:C {{u: $k}}) RETURN {NUMBERS} LIMIT 100000")),
        ("a start its WHERE seeks", format!("MATCH path = (a:C)-[:R*1..2]-(c:C {{k: $k}}) WHERE a.k = 7 RETURN {NUMBERS} LIMIT 100000")),
        ("an existence test", format!("MATCH path = (a:C)-[:R*1..2]->(c:C {{k: $k}}) WHERE (a)-[:S]->(:D {{k: 1}}) RETURN {NUMBERS} LIMIT 100000")),
        ("a map that reads the start", format!("MATCH path = (a:C)-[:R*1..2 {{s: a.x}}]->(c:C {{k: $k}}) RETURN {NUMBERS} LIMIT 100000")),
        ("an optional match after it", format!("MATCH path = (a:C)-[:R*1..2]->(c:C {{k: $k}}) OPTIONAL MATCH (a)-[:S]->(d:D) RETURN {NUMBERS}, d.k AS d LIMIT 100000")),
    ] {
        let (turned, written, n) = both(&g, &q, &k(0));
        assert_eq!(n, 0, "{what} was turned: `{q}`");
        assert_eq!(turned, written, "{what}: turned and as written answer apart: `{q}`");
        assert!(written.is_ok_and(|rows| !rows.is_empty()), "{what}: finds rows: `{q}`");
    }
    // A walk that keeps the last relationships of each node, a step at a time.
    g.set_expand_truncation(true);
    let q = format!("MATCH path = (a:C)-[:R*1..2]->(c:C {{k: $k}}) RETURN {NUMBERS} LIMIT 100000");
    let params = [
        ("k", Value::Int(0)),
        ("truncationLimit", Value::Int(1)),
        ("truncationProperty", Value::Str("p".into())),
    ];
    let (turned, written, _) = both(&g, &q, &params);
    assert_eq!(turned, written, "a truncated step: turned and as written answer apart");
    assert!(written.is_ok_and(|rows| !rows.is_empty() && rows.len() < 12), "a step was truncated");
}

/// On a graph whose nodes keep the identities they were imported with, the
/// path's nodes answer them in the written order.
#[test]
fn imported_identities_are_given_in_the_written_order() {
    let (g, ids) = graph("indexed");
    let identity = |k: usize| format!("4:92c0b34c-0000-4a5b-8c6d-000000000001:{k}");
    for k in [0, 1, 4] {
        g.adopt_identity(ids[k], &identity(k)).expect("adopt");
    }
    let q = "MATCH path = (a:C)-[:R*1..2]->(c:C {k: $k}) \
             RETURN [n IN nodes(path) | elementId(n)] AS es, elementId(a) AS a, elementId(c) AS c LIMIT 200";
    let rows = turned_alike(&g, q, &k(0), "imported identities");
    let [four, one, none] = [4, 1, 0].map(|k| Value::Str(identity(k)));
    let row = vec![Value::List(vec![four.clone(), one, none.clone()].into()), four, none];
    assert_eq!(rows.len(), 12);
    assert!(rows.contains(&format!("{row:?}")), "4 to 1 to 0 by their identities: {rows:#?}");
}

/// The statement in use a hundred times, eight at once over an executor, over
/// keys with few paths and with many, turned and as written: the answers as
/// sets, and the most one held by its meter and the longest one took, printed.
#[test]
#[ignore = "a load and a measurement: run in release with --ignored --nocapture"]
fn a_hundred_limited_paths_eight_at_once() {
    const NODES: usize = 6_000;
    const HUBS: usize = 5;
    const LIMIT: usize = 200;
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let ids: Vec<u64> = (0..NODES)
        .map(|i| {
            let mut m = BTreeMap::new();
            m.insert("k".to_string(), Value::Int(i as i64));
            for name in ["x", "y", "z", "text"] {
                m.insert(name.to_string(), Value::Str(format!("{name}{i:0>200}")));
            }
            g.create_node(&["C".to_string()], &m).expect("node")
        })
        .collect();
    // Hub `h` is reached from every fortieth node, and each node past the hubs
    // from the one before it.
    let mut p = 0;
    for i in HUBS..NODES {
        if i % 40 < HUBS {
            p += 1;
            rel(&g, (ids[i], i as i64), ids[i % 40], p);
        }
        if i > HUBS {
            p += 1;
            rel(&g, (ids[i - 1], i as i64 - 1), ids[i], p);
        }
    }
    ddl(&g, "CREATE INDEX c_k FOR (n:C) ON (n.k)");
    // Every fifth key a hub's, the others with a handful of paths.
    let key = |i: usize| if i.is_multiple_of(5) { (i / 5) % HUBS } else { 1_000 + 37 * i };
    let q = format!("MATCH path = (a:C)-[:R*1..2]-(c:C {{k: $k}}) RETURN {NUMBERS}, {COLUMNS} LIMIT 200");
    let every = q.replace("LIMIT 200", "LIMIT 10000000");
    g.set_selective_anchor(false);
    let whole: BTreeMap<usize, BTreeSet<String>> = (0..100)
        .map(key)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|key| {
            let rows = in_order(run(&g, &every, &k(key as i64))).expect("the whole answer");
            (key, rows.into_iter().collect())
        })
        .collect();
    let was = (MEMORY_MAX_MB.swap(8_000, Relaxed), STATEMENT_POOL.swap(0, Relaxed));
    g.set_exec(Some(Arc::new(TestExec(4))));
    for turned in [true, false] {
        g.set_selective_anchor(turned);
        let one = |worker: usize| {
            let (mut most, mut longest) = (0u64, std::time::Duration::ZERO);
            for i in (worker..100).step_by(8) {
                let _ = take_last_statement_peak();
                let began = std::time::Instant::now();
                let rows = run(&g, &q, &k(key(i) as i64));
                longest = longest.max(began.elapsed());
                most = most.max(take_last_statement_peak());
                let rows = in_order(rows).unwrap_or_else(|e| panic!("turned {turned}, key {}: {e}", key(i)));
                let whole = &whole[&key(i)];
                assert_eq!(rows.len(), whole.len().min(LIMIT), "turned {turned}, key {}", key(i));
                assert!(rows.iter().all(|r| whole.contains(r)), "turned {turned}, key {}: a path that isn't", key(i));
                assert_eq!(rows.iter().collect::<BTreeSet<_>>().len(), rows.len(), "turned {turned}: a path twice");
            }
            (most, longest)
        };
        let (most, longest) = std::thread::scope(|s| {
            let workers: Vec<_> = (0..8).map(|w| s.spawn(move || one(w))).collect();
            workers.into_iter().map(|w| w.join().expect("a worker")).fold(
                (0, std::time::Duration::ZERO),
                |(m, l), (most, longest)| (m.max(most), l.max(longest)),
            )
        });
        println!("turned {turned}: at most {most} bytes by the meter, {longest:?} the longest");
    }
    MEMORY_MAX_MB.store(was.0, Relaxed);
    STATEMENT_POOL.store(was.1, Relaxed);
}
