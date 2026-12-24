//! Independent OPTIONAL MATCHes are aggregated apart, never multiplied
//! (ledger L-2380).
//!
//! An application's project summary, `MATCH (p:Aster {id: $id}) OPTIONAL
//! MATCH (a:Fennel)-[:FORAGES_IN]->(p) OPTIONAL MATCH
//! (w:Anvil)-[:FORAGES_IN]->(p) OPTIONAL MATCH
//! (s:Spruce)-[:SPLASHES]->(p) RETURN count(DISTINCT a) AS
//! articles, count(DISTINCT w) AS items, count(DISTINCT s) AS spaces`, built
//! the product of a project's articles, items and spaces only to count the
//! distinct values of each, and ran to the 30 s statement limit eight times in
//! ninety minutes, where Neo4j answers it.
//!
//! Held here: the statement over a project whose product is 360,000 rows
//! answers its exact counts with each factor aggregated apart; every shape the
//! window takes answers what the same statement answers on the product (the
//! statement with `count(*)` added, which no window takes) — an empty factor,
//! every factor empty, no project matched, several projects grouped by
//! project, by team and not at all, a factor whose WHERE keeps nothing,
//! `collect(DISTINCT)`, `min`, `max`, `sum(DISTINCT)`, two relationships to
//! one article, and a WITH closing the window; and the shapes it must leave
//! alone — an aggregate that counts rows, a factor reading another's
//! variable, a key read from a factor, a WITH that filters, a lone OPTIONAL
//! MATCH, a NaN under DISTINCT or in a key — are left alone and answer the
//! product's answer.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const FACTORED: &str = "interp.independent OPTIONAL MATCH factors were aggregated apart";
const NAN: &str = "interp.independent OPTIONAL MATCH factors met a NaN and ran as written";

const LEAD: &str = "MATCH (p:Aster {id: $id})";
const ARTICLES: &str = "OPTIONAL MATCH (a:Fennel)-[:FORAGES_IN]->(p)";
const ITEMS: &str = "OPTIONAL MATCH (w:Anvil)-[:FORAGES_IN]->(p)";
const SPACES: &str = "OPTIONAL MATCH (s:Spruce)-[:SPLASHES]->(p)";
const COUNTS: &str = "count(DISTINCT a) AS articles, count(DISTINCT w) AS items, count(DISTINCT s) AS spaces";

fn text(s: &str) -> Value {
    Value::Str(s.to_string())
}

fn int(n: i64) -> Value {
    Value::Int(n)
}

fn list(xs: &[&str]) -> Value {
    Value::List(xs.iter().map(|x| text(x)).collect::<Vec<Value>>().into())
}

fn counted(g: &Graph, src: &str, id: Option<&str>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let mut params = BTreeMap::new();
    if let Some(id) = id {
        params.insert("id".to_string(), text(id));
    }
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, params.clone()));
    (
        r.unwrap_or_else(|e| panic!("run {src} ({id:?}): {e:?}")).rows,
        c.into_iter().collect(),
    )
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// Each list's items in one order: `collect` keeps the order its rows came
/// in, which is the walk's, and a factor walked on its own and the same
/// factor walked once per row of another need not agree on it.
fn normalised(rows: Vec<Vec<Value>>) -> Vec<Vec<Value>> {
    rows.into_iter()
        .map(|row| {
            row.into_iter()
                .map(|v| match v {
                    Value::List(items) => {
                        let mut items: Vec<Value> = items.iter().cloned().collect();
                        items.sort_by_key(|x| format!("{x:?}"));
                        Value::List(items.into())
                    }
                    other => other,
                })
                .collect()
        })
        .collect()
}

/// The product's answer: `src` with `count(*) AS whole` first in its RETURN,
/// which no window takes, its first column dropped.
fn on_the_product(g: &Graph, src: &str, id: Option<&str>) -> Vec<Vec<Value>> {
    let at = src.rfind(" RETURN ").expect("a RETURN") + " RETURN ".len();
    let oracle = format!("{}count(*) AS whole, {}", &src[..at], &src[at..]);
    let (rows, c) = counted(g, &oracle, id);
    assert_eq!(count(&c, FACTORED), 0, "{oracle}: {c:#?}");
    normalised(rows.into_iter().map(|r| r[1..].to_vec()).collect())
}

/// `src` is answered factor by factor, and answers what it answers on the
/// product; its rows, lists in one order.
fn factored_as_on_the_product(g: &Graph, src: &str, id: Option<&str>) -> Vec<Vec<Value>> {
    let (got, c) = counted(g, src, id);
    assert_eq!(count(&c, FACTORED), 1, "{src} ({id:?}): {c:#?}");
    assert_eq!(count(&c, NAN), 0, "{src} ({id:?}): {c:#?}");
    let got = normalised(got);
    assert_eq!(got, on_the_product(g, src, id), "{src} ({id:?})");
    got
}

fn node(g: &Graph, label: &str, props: &[(&str, Value)]) -> u64 {
    let props: BTreeMap<String, Value> = props
        .iter()
        .map(|(k, v)| ((*k).to_string(), v.clone()))
        .collect();
    g.create_node(&[label.to_string()], &props).expect("node")
}

fn edge(g: &Graph, from: u64, rel_type: &str, to: u64) {
    g.create_rel(from, rel_type, to, &BTreeMap::new())
        .expect("relationship");
}

/// Four projects in two teams, an article's `created` and an item's
/// `updatedAt` in brackets, and `a2 CITES a3`:
///
/// - p1 (t1): articles a1 (10, by TWO relationships), a2 (20), a3 (30);
///   items w1 (100), w2 (200); no space.
/// - p2 (t1): nothing.
/// - p3 (t2): article a4 (40); items w3 (300), w4 (400), w5 (500); spaces
///   s1, s2.
/// - p4 (t2): articles a4, a5 (50); item w6 (600); space s2.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let project = |id: &str, team: &str| node(&g, "Aster", &[("id", text(id)), ("team", text(team))]);
    let article = |id: &str, created: i64| {
        node(&g, "Fennel", &[("id", text(id)), ("created", int(created))])
    };
    let item = |id: &str, at: i64| node(&g, "Anvil", &[("id", text(id)), ("updatedAt", int(at))]);
    let space = |id: &str| node(&g, "Spruce", &[("id", text(id))]);
    let p1 = project("p1", "t1");
    project("p2", "t1");
    let p3 = project("p3", "t2");
    let p4 = project("p4", "t2");
    let a = [
        article("a1", 10),
        article("a2", 20),
        article("a3", 30),
        article("a4", 40),
        article("a5", 50),
    ];
    // a1 belongs to p1 by TWO relationships: two paths to one article.
    for (i, p) in [(0, p1), (0, p1), (1, p1), (2, p1), (3, p3), (3, p4), (4, p4)] {
        edge(&g, a[i], "FORAGES_IN", p);
    }
    edge(&g, a[1], "MIGRATES_TO", a[2]);
    let w = [
        item("w1", 100),
        item("w2", 200),
        item("w3", 300),
        item("w4", 400),
        item("w5", 500),
        item("w6", 600),
    ];
    for (i, p) in [(0, p1), (1, p1), (2, p3), (3, p3), (4, p3), (5, p4)] {
        edge(&g, w[i], "FORAGES_IN", p);
    }
    let s = [space("s1"), space("s2")];
    for (i, p) in [(0, p3), (1, p3), (1, p4)] {
        edge(&g, s[i], "SPLASHES", p);
    }
    g
}

/// One project whose factors multiply to 360,000 rows — 300 articles, 400
/// items, 3 spaces — beside another the statement must not count.
fn wide_estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for (id, articles, items, spaces) in [("wide", 300, 400, 3), ("other", 5, 7, 2)] {
        let p = node(&g, "Aster", &[("id", text(id))]);
        for n in 0..articles {
            let a = node(&g, "Fennel", &[("id", text(&format!("{id}-a{n}")))]);
            edge(&g, a, "FORAGES_IN", p);
        }
        for n in 0..items {
            let w = node(&g, "Anvil", &[("id", text(&format!("{id}-w{n}")))]);
            edge(&g, w, "FORAGES_IN", p);
        }
        for n in 0..spaces {
            let s = node(&g, "Spruce", &[("id", text(&format!("{id}-s{n}")))]);
            edge(&g, s, "SPLASHES", p);
        }
    }
    g
}

/// THE PRODUCTION STATEMENT over a product of 360,000 rows: the exact
/// counts, each factor aggregated apart.
#[test]
fn the_project_summary_counts_each_factor_apart() {
    let g = wide_estate();
    let src = format!("{LEAD} {ARTICLES} {ITEMS} {SPACES} RETURN {COUNTS}");
    let (got, c) = counted(&g, &src, Some("wide"));
    assert_eq!(got, [vec![int(300), int(400), int(3)]], "{c:#?}");
    assert_eq!(count(&c, FACTORED), 1, "{c:#?}");
    assert_eq!(count(&c, NAN), 0, "{c:#?}");
    let (got, c) = counted(&g, &src, Some("other"));
    assert_eq!(got, [vec![int(5), int(7), int(2)]]);
    assert_eq!(count(&c, FACTORED), 1, "{c:#?}");
}

/// EACH PROJECT: an empty factor, every factor empty, two relationships to
/// one article, and no project at all — the one row an aggregation over no
/// row answers — each as on the product.
#[test]
fn each_project_counts_as_on_the_product() {
    let g = estate();
    let src = format!("{LEAD} {ARTICLES} {ITEMS} {SPACES} RETURN {COUNTS}");
    for (id, want) in [
        ("p1", [3, 2, 0]),
        ("p2", [0, 0, 0]),
        ("p3", [1, 3, 2]),
        ("p4", [2, 1, 1]),
        ("nope", [0, 0, 0]),
    ] {
        let got = factored_as_on_the_product(&g, &src, Some(id));
        let want: Vec<Value> = want.iter().map(|n| int(*n)).collect();
        assert_eq!(got, [want], "{id}");
    }
    // TWO PATHS TO ONE ARTICLE are one article.
    let one = format!(
        "{LEAD} OPTIONAL MATCH (a:Fennel {{id: 'a1'}})-[:FORAGES_IN]->(p) {ITEMS} \
         RETURN count(DISTINCT a) AS articles, count(DISTINCT w) AS items"
    );
    let got = factored_as_on_the_product(&g, &one, Some("p1"));
    assert_eq!(got, [vec![int(1), int(2)]]);
}

/// SEVERAL INCOMING ROWS, grouped by project, by team (a4 and s2 belong to
/// both of t2's projects, and count once in it) and not at all; and a
/// grouping over no row, which answers none.
#[test]
fn several_projects_group_as_on_the_product() {
    let g = estate();
    let by_id = format!(
        "MATCH (p:Aster) {ARTICLES} {ITEMS} {SPACES} RETURN p.id AS id, {COUNTS} ORDER BY id"
    );
    let got = factored_as_on_the_product(&g, &by_id, None);
    assert_eq!(
        got,
        vec![
            vec![text("p1"), int(3), int(2), int(0)],
            vec![text("p2"), int(0), int(0), int(0)],
            vec![text("p3"), int(1), int(3), int(2)],
            vec![text("p4"), int(2), int(1), int(1)],
        ]
    );
    let by_team = format!(
        "MATCH (p:Aster) {ARTICLES} {ITEMS} {SPACES} \
         RETURN p.team AS team, count(DISTINCT p) AS projects, {COUNTS} ORDER BY team"
    );
    let got = factored_as_on_the_product(&g, &by_team, None);
    assert_eq!(
        got,
        vec![
            vec![text("t1"), int(2), int(3), int(2), int(0)],
            vec![text("t2"), int(2), int(2), int(4), int(2)],
        ]
    );
    let all = format!("MATCH (p:Aster) {ARTICLES} {ITEMS} {SPACES} RETURN {COUNTS}");
    let got = factored_as_on_the_product(&g, &all, None);
    assert_eq!(got, [vec![int(5), int(6), int(2)]]);
    let none = format!("{LEAD} {ARTICLES} {ITEMS} {SPACES} RETURN p.id AS id, {COUNTS}");
    let got = factored_as_on_the_product(&g, &none, Some("nope"));
    assert!(got.is_empty(), "{got:?}");
}

/// `collect(DISTINCT)`, `min`, `max` and `sum(DISTINCT)`, and a factor whose
/// WHERE keeps none of its matches — still one null row — each as on the
/// product.
#[test]
fn collect_min_max_and_a_where_that_keeps_nothing_answer_as_on_the_product() {
    let g = estate();
    let src = format!(
        "{LEAD} {ARTICLES} {ITEMS} {SPACES} RETURN collect(DISTINCT a.id) AS ids, min(a.created) AS first, \
         max(w.updatedAt) AS last, sum(DISTINCT a.created) AS total, collect(DISTINCT s.id) AS spaces"
    );
    for (id, want) in [
        ("p1", vec![list(&["a1", "a2", "a3"]), int(10), int(200), int(60), list(&[])]),
        ("p2", vec![list(&[]), Value::Null, Value::Null, int(0), list(&[])]),
        ("p3", vec![list(&["a4"]), int(40), int(500), int(40), list(&["s1", "s2"])]),
        ("p4", vec![list(&["a4", "a5"]), int(40), int(600), int(90), list(&["s2"])]),
    ] {
        let got = factored_as_on_the_product(&g, &src, Some(id));
        assert_eq!(got, [want], "{id}");
    }
    let keeps_nothing = format!(
        "{LEAD} {ARTICLES} {ITEMS} OPTIONAL MATCH (s:Spruce)-[:SPLASHES]->(p) WHERE s.id = 'nobody' \
         RETURN {COUNTS}, min(s.id) AS firstSpace"
    );
    let got = factored_as_on_the_product(&g, &keeps_nothing, Some("p3"));
    assert_eq!(got, [vec![int(1), int(3), int(0), Value::Null]]);
}

/// A WITH closing the window passes its groups on to what follows.
#[test]
fn a_with_closing_the_window_passes_its_groups_on() {
    let g = estate();
    let src = format!(
        "MATCH (p:Aster) {ARTICLES} {ITEMS} {SPACES} WITH p, {COUNTS} \
         RETURN p.id AS id, articles + items + spaces AS total, articles ORDER BY id"
    );
    let (got, c) = counted(&g, &src, None);
    assert_eq!(count(&c, FACTORED), 1, "{c:#?}");
    assert_eq!(
        got,
        vec![
            vec![text("p1"), int(5), int(3)],
            vec![text("p2"), int(0), int(0)],
            vec![text("p3"), int(6), int(1)],
            vec![text("p4"), int(4), int(2)],
        ]
    );
}

/// AN AGGREGATE THAT COUNTS ROWS counts the product's: p1's four article rows
/// (a1 by two relationships) times its two items times its one null space
/// row. Left alone, and answered as the product answers it.
#[test]
fn an_aggregate_that_counts_rows_is_left_on_the_product() {
    let g = estate();
    for (aggregate, want) in [
        ("count(a)", int(8)),
        ("count(*)", int(8)),
        ("size(collect(a.id))", int(8)),
        ("count(w)", int(8)),
        ("sum(a.created)", int(140)),
    ] {
        let src = format!(
            "{LEAD} {ARTICLES} {ITEMS} {SPACES} RETURN {aggregate} AS n, count(DISTINCT w) AS items"
        );
        let (got, c) = counted(&g, &src, Some("p1"));
        assert_eq!(count(&c, FACTORED), 0, "{src}: {c:#?}");
        assert_eq!(got, [vec![want, int(2)]], "{src}");
    }
}

/// WHAT IT MUST LEAVE ALONE: a factor reading another's variable, in its
/// WHERE and in its pattern; a grouping key read from a factor; a WITH that
/// filters its groups; a lone OPTIONAL MATCH. Each answers as the product.
#[test]
fn the_shapes_it_must_leave_alone_are_left_alone() {
    let g = estate();
    let cases = [
        (
            format!(
                "{LEAD} {ARTICLES} {ITEMS} WHERE w.updatedAt > a.created \
                 RETURN count(DISTINCT a) AS articles, count(DISTINCT w) AS items"
            ),
            Some("p1"),
            vec![vec![int(3), int(2)]],
        ),
        (
            format!(
                "{LEAD} {ARTICLES} OPTIONAL MATCH (a)-[:MIGRATES_TO]->(c:Fennel) \
                 RETURN count(DISTINCT a) AS articles, count(DISTINCT c) AS cited"
            ),
            Some("p1"),
            vec![vec![int(3), int(1)]],
        ),
        (
            format!(
                "{LEAD} {ARTICLES} {ITEMS} RETURN a.id AS article, count(DISTINCT w) AS items ORDER BY article"
            ),
            Some("p1"),
            vec![
                vec![text("a1"), int(2)],
                vec![text("a2"), int(2)],
                vec![text("a3"), int(2)],
            ],
        ),
        (
            format!(
                "MATCH (p:Aster) {ARTICLES} {ITEMS} {SPACES} \
                 WITH p, count(DISTINCT a) AS articles, count(DISTINCT w) AS items WHERE articles > 0 \
                 RETURN p.id AS id, articles, items ORDER BY id"
            ),
            None,
            vec![
                vec![text("p1"), int(3), int(2)],
                vec![text("p3"), int(1), int(3)],
                vec![text("p4"), int(2), int(1)],
            ],
        ),
        (
            format!("{LEAD} {ARTICLES} RETURN count(DISTINCT a) AS articles"),
            Some("p1"),
            vec![vec![int(3)]],
        ),
    ];
    for (src, id, want) in cases {
        let (got, c) = counted(&g, &src, id);
        assert_eq!(count(&c, FACTORED), 0, "{src}: {c:#?}");
        assert_eq!(got, want, "{src}");
    }
}

/// A NaN UNDER DISTINCT, or in a grouping key. DISTINCT never takes one NaN
/// for another, so over the product a NaN counts once for every row of the
/// other factors, and a NaN key is a group of every product row: the window
/// meets it and runs as written, and the answer is the product's.
#[test]
fn a_nan_under_distinct_or_in_a_key_runs_as_written() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let p = node(&g, "Aster", &[("id", text("pn")), ("weight", Value::Float(f64::NAN))]);
    for n in 0..2 {
        let a = node(
            &g,
            "Fennel",
            &[("id", text(&format!("n{n}"))), ("score", Value::Float(f64::NAN))],
        );
        edge(&g, a, "FORAGES_IN", p);
    }
    for n in 0..3 {
        let w = node(&g, "Anvil", &[("id", text(&format!("x{n}")))]);
        edge(&g, w, "FORAGES_IN", p);
    }
    // Two NaN scores times three items: six product rows, six NaNs.
    let src = format!(
        "{LEAD} {ARTICLES} {ITEMS} RETURN count(DISTINCT a.score) AS scores, count(DISTINCT w) AS items"
    );
    let (got, c) = counted(&g, &src, Some("pn"));
    assert_eq!(count(&c, FACTORED), 0, "{c:#?}");
    assert_eq!(count(&c, NAN), 1, "{c:#?}");
    assert_eq!(got, [vec![int(6), int(3)]]);
    // A NaN key: a group of each of the six product rows.
    let src = format!(
        "{LEAD} {ARTICLES} {ITEMS} \
         RETURN p.weight AS weight, count(DISTINCT a) AS articles, count(DISTINCT w) AS items"
    );
    let (got, c) = counted(&g, &src, Some("pn"));
    assert_eq!(count(&c, FACTORED), 0, "{c:#?}");
    assert_eq!(count(&c, NAN), 1, "{c:#?}");
    assert_eq!(got.len(), 6, "{got:?}");
    for row in &got {
        assert!(matches!(row[0], Value::Float(f) if f.is_nan()), "{row:?}");
        assert_eq!(row[1..], [int(1), int(1)], "{row:?}");
    }
}
