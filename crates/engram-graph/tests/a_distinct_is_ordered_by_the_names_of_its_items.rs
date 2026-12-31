//! `RETURN DISTINCT p.v AS x ORDER BY x` over a hop, in one stage and behind another: the columns answer it, to
//! the general plan's rows in its order, with ties, nulls and values of several kinds, down and up, a page and
//! all. A column named as a bound node hides it: such a statement is the general plan's, its error too.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::explain::describe;
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Result<Vec<Vec<Value>>, String>;

const TAKEN: &str = "interp.recogniser claimed: the columnar pipeline";
const THE_ROAD: &str = "may be answered by the columnar pipeline";

fn run(g: &Graph, q: &str) -> (Rows, bool) {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &parsed, BTreeMap::new()));
    (r.map(|r| r.rows).map_err(|e| format!("{e:?}")), c.contains_key(TAKEN))
}

/// What both plans answer, which must be one thing, and whether the columns answered.
fn both(g: &Graph, q: &str) -> (Rows, bool) {
    g.set_columnar_scans(false);
    let (general, _) = run(g, q);
    g.set_columnar_scans(true);
    let (rows, taken) = run(g, q);
    assert_eq!(rows, general, "other rows, or in another order, than the general plan's: `{q}`");
    (rows, taken)
}

/// Made-up numbers, the same on every run.
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) % n as u64) as usize
    }

    fn of<'a>(&mut self, all: &[&'a str]) -> &'a str {
        all[self.below(all.len())]
    }
}

/// Few values of many kinds: numbers, two that are equal, texts, booleans, a date, and none.
fn value(at: usize) -> Option<Value> {
    Some(match at {
        0..=3 => Value::Int(at as i64),
        4 => Value::Float(2.5),
        5 => Value::Float(1.0),
        6 => Value::Str("1".into()),
        7 => Value::Str("b".into()),
        8 => Value::Bool(true),
        9 => Value::Date(18_262),
        _ => return None,
    })
}

/// Eight reeds, near each other at random, that hold twenty ponds at random, some twice.
fn estate(r: &mut Numbers) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let node = |label: &str, id: usize, r: &mut Numbers| {
        let mut props = BTreeMap::from([("id".to_string(), Value::Int(id as i64))]);
        for p in ["v", "w"] {
            if let Some(v) = value(r.below(12)) {
                props.insert(p.to_string(), v);
            }
        }
        g.create_node(&[label.to_string()], &props).expect("a node")
    };
    let reeds: Vec<u64> = (0..8).map(|i| node("Reed", i, r)).collect();
    let ponds: Vec<u64> = (0..20).map(|i| node("Pond", i, r)).collect();
    for _ in 0..12 {
        let (a, b) = (reeds[r.below(8)], reeds[r.below(8)]);
        g.create_rel(a, "NEAR", b, &BTreeMap::new()).expect("a relationship");
    }
    for _ in 0..45 {
        let props = value(r.below(12)).map(|n| ("n".to_string(), n)).into_iter().collect();
        g.create_rel(reeds[r.below(8)], "HOLDS", ponds[r.below(20)], &props).expect("a relationship");
    }
    g
}

/// ONE STAGE, TWO AND THREE, one item and several, by one name, by two or by the same twice over, up and down: every
/// one is answered as the general plan answers it, by the road the items themselves in the names' place go.
#[test]
fn drawn_statements_are_answered_as_the_general_plan_does() {
    let (mut answered, mut taken, mut asked) = (0usize, [0usize; 3], 0usize);
    // The hard ones: rows that tie by their keys, a null among the keys, values of two kinds there, a page
    // that cuts them.
    let (mut ties, mut nulls, mut kinds, mut pages) = (0usize, 0usize, 0usize, 0usize);
    for seed in 0..30 {
        let mut r = Numbers(seed * 7_919 + 3);
        let g = estate(&mut r);
        for _ in 0..12 {
            let before = r.of(&[
                "",
                "MATCH (a:Reed)-[:NEAR]->(b:Reed) WITH DISTINCT b ",
                "MATCH (c:Reed)-[:NEAR]->(a:Reed) WITH DISTINCT a MATCH (a)-[:NEAR]->(b:Reed) WITH DISTINCT b ",
            ]);
            let start = if before.is_empty() { "(b:Reed)" } else { "(b)" };
            let (items, names): (&str, &[&str]) = match r.below(5) {
                0 => ("p.v AS x", &["x"]),
                1 => ("p.v AS x, h.n AS y", &["x", "y", "y, x", "x, y"]),
                2 => ("b.w AS y, p.w AS x, p.id AS z", &["x", "y, x", "z", "x, y, z"]),
                3 => ("p AS x, h.n AS y", &["x", "y", "y, x"]),
                _ => ("h.n AS x, b.v AS y", &["y", "x, y", "y, p"]),
            };
            // `y, p`: a name of the pattern that is no item's, by which no DISTINCT is ordered.
            let names = r.of(names);
            let down = |r: &mut Numbers, n: &str| if r.below(2) == 0 { format!("{n} DESC") } else { n.to_string() };
            let order: Vec<String> = names.split(", ").map(|n| down(&mut r, n)).collect();
            let page = r.of(&["", " LIMIT 4", " SKIP 2 LIMIT 5", " SKIP 3"]);
            let q = format!("{before}MATCH {start}-[h:HOLDS]->(p:Pond) RETURN DISTINCT {items} ORDER BY {}{page}", order.join(", "));
            let (rows, was_taken) = both(&g, &q);
            if names.contains('p') {
                continue;
            }
            let rows = rows.unwrap_or_else(|e| panic!("refused: `{q}`: {e}"));
            // The same with each item itself in its name's place: the same rows, by the same road.
            let itself = |n: &str| {
                let of = |it: &str| it.split_once(" AS ").filter(|(_, name)| *name == n).map(|(e, _)| e.to_string());
                items.split(", ").find_map(of).expect("an item")
            };
            let by_the_items: Vec<String> = order
                .iter()
                .map(|key| match key.strip_suffix(" DESC") {
                    Some(n) => format!("{} DESC", itself(n)),
                    None => itself(key),
                })
                .collect();
            let same = q.replace(&format!("ORDER BY {}", order.join(", ")), &format!("ORDER BY {}", by_the_items.join(", ")));
            let (theirs, by_the_items_taken) = both(&g, &same);
            assert_eq!(theirs.as_ref(), Ok(&rows), "`{q}` and `{same}`");
            asked += 1;
            taken[before.matches("WITH").count()] += usize::from(was_taken);
            assert_eq!(was_taken, by_the_items_taken, "left to the general plan: `{q}`, and not `{same}`");
            answered += usize::from(!rows.is_empty());
            // What the keys hold, by the items' places.
            let place = |n: &str| items.split(", ").position(|it| it.ends_with(&format!(" AS {n}"))).expect("an item");
            let keys: Vec<Vec<&Value>> = rows.iter().map(|row| names.split(", ").map(|n| &row[place(n)]).collect()).collect();
            ties += usize::from(keys.windows(2).any(|two| two[0] == two[1]));
            nulls += usize::from(keys.iter().flatten().any(|v| matches!(v, Value::Null)));
            let kind = |v: &&Value| std::mem::discriminant(*v);
            kinds += usize::from(keys.windows(2).any(|two| kind(&two[0][0]) != kind(&two[1][0])));
            pages += usize::from(!page.is_empty());
        }
    }
    let told = format!("asked {asked}, taken by one stage, two, three {taken:?}, answered with rows {answered}; ties {ties}, nulls {nulls}, kinds {kinds}, pages {pages}");
    assert!(taken[0] > 60 && taken[1] > 60, "left to the general plan: {told}");
    assert!(asked > 300 && answered > 250, "the premise: {told}");
    assert!(ties > 40 && nulls > 60 && kinds > 100 && pages > 150, "the premise, the hard ones: {told}");
}

/// THE COLUMN HIDES THE NODE. `n.k` behind `n.k AS n` asks a number for a property and is refused; and by the
/// name alone it is ordered by the column, as ever, by the general plan.
#[test]
fn a_column_hides_the_node_it_is_named_as() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "UNWIND range(0, 5) AS i CREATE (:Reed {id: i})-[:NEAR]->(:Reed {id: i + 10})",
        "MATCH (b:Reed) CREATE (b)-[:HOLDS]->(:Pond {k: 7 - b.id % 5})",
    ] {
        run(&g, q).0.unwrap_or_else(|e| panic!("`{q}`: {e}"));
    }
    for before in ["MATCH (b:Reed)", "MATCH (a:Reed)-[:NEAR]->(b:Reed) WITH DISTINCT b MATCH (b)"] {
        let hop = format!("{before}-[:HOLDS]->(p:Pond)");
        for refused in ["p.k AS p ORDER BY p.k", "p.k AS p, b.id AS i ORDER BY i, p.k", "b.id AS b ORDER BY b.id DESC LIMIT 3"] {
            let q = format!("{hop} RETURN DISTINCT {refused}");
            g.set_columnar_scans(true);
            let (rows, _) = run(&g, &q);
            assert!(rows.is_err(), "ordered by the node the column hides: `{q}`: {rows:?}");
            let (general, taken) = both(&g, &q);
            assert!(general.is_err() && !taken, "the general plan's to refuse: `{q}`: {general:?}");
        }
        for by_the_column in ["p.k AS p ORDER BY p", "p.k AS p ORDER BY p DESC LIMIT 2", "p.k AS b, b.id AS i ORDER BY b, i"] {
            let q = format!("{hop} RETURN DISTINCT {by_the_column}");
            let (rows, taken) = both(&g, &q);
            assert!(rows.is_ok_and(|rows| !rows.is_empty()) && !taken, "the general plan's: `{q}`");
        }
    }
}

/// EXPLAIN says that the columns may answer it, and doesn't with the switch off, when they don't.
#[test]
fn a_plan_says_its_road_and_a_switch_takes_it_away() {
    let g = estate(&mut Numbers(11));
    let told = |q: &str| format!("{:?}", describe(&g, &parse_any(q).expect("parses"), &BTreeMap::new()).expect("described"));
    for q in [
        "MATCH (b:Reed)-[:HOLDS]->(p:Pond) RETURN DISTINCT p.v AS x ORDER BY x",
        "MATCH (a:Reed)-[:NEAR]->(b:Reed) WITH DISTINCT b MATCH (b)-[:HOLDS]->(p:Pond) RETURN DISTINCT p.v AS x ORDER BY x DESC LIMIT 3",
    ] {
        assert!(told(q).contains(THE_ROAD), "`{q}`: {}", told(q));
        let on = both(&g, q);
        g.set_distinct_by_alias(false);
        let off = both(&g, q);
        assert!(!told(q).contains(THE_ROAD), "`{q}`: {}", told(q));
        g.set_distinct_by_alias(true);
        assert_eq!((on.1, off.1), (true, false), "`{q}`");
        assert_eq!(on.0, off.0, "`{q}`");
        // By the item itself it is taken either way.
        let by_the_item = q.replace("ORDER BY x", "ORDER BY p.v");
        assert_eq!(both(&g, &by_the_item).0, on.0, "`{by_the_item}`");
    }
}
