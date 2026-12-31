//! `MATCH .. WITH .. MATCH (b)-[h:R]->(p)-[:S]->(m) WHERE h.n < 3 AND m.name = 'x' ..`: each
//! condition of a later stage is asked as soon as the names it reads are bound, and no later hop
//! makes a row it drops. The rows and their order are those of asking them all at the end, and
//! the general plan's; over two schemas, by the same road.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DROPPED: &str = "interp.pipeline a stage's rows dropped by a condition before its last hop";
const CLAIMED: &str = "interp.recogniser claimed: the columnar pipeline";
const STAGES: [&str; 2] = ["interp.dispatch run_multistage", "interp.dispatch run_pipeline"];

/// The second schema's names for the first's.
const OTHERS: [(&str, &str); 8] = [
    (":Reed", ":Lantern"),
    (":Pond", ":Attic"),
    (":Moor", ":Street"),
    (":HOLDS", ":LIT_BY"),
    (":NEAR", ":ABOVE"),
    (":LIES_IN", ":STANDS_ON"),
    (".name", ".title"),
    ("name:", "title:"),
];

fn renamed(q: &str) -> String {
    OTHERS.iter().fold(q.to_string(), |q, (name, other)| q.replace(name, other))
}

type Rows = Result<Vec<Vec<Value>>, String>;

fn run(g: &Graph, q: &str) -> Rows {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    let params = BTreeMap::from([("none".to_string(), Value::Null)]);
    run_query(g, &parsed, params).map(|r| r.rows).map_err(|e| format!("{e:?}"))
}

fn empty() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

/// Eight `Reed {id, name}`, each `NEAR` the next two; each `HOLDS {n}` four of twelve `Pond {id,
/// name}` and the one of its own id; each `Pond` `LIES_IN` one or two of three `Moor {id, name}`.
fn estate(names: fn(&str) -> String) -> Graph {
    let g = empty();
    for q in [
        "UNWIND range(0, 7) AS i CREATE (:Reed {id: i, name: 'r' + toString(i % 3)}) RETURN 1",
        "UNWIND range(0, 11) AS i CREATE (:Pond {id: i, name: 'p' + toString(i % 4)}) RETURN 1",
        "UNWIND range(0, 2) AS i CREATE (:Moor {id: i, name: 'm' + toString(i % 2)}) RETURN 1",
        "MATCH (a:Reed), (b:Reed) WHERE (b.id - a.id + 8) % 8 IN [1, 2] CREATE (a)-[:NEAR]->(b) RETURN 1",
        "MATCH (a:Reed), (p:Pond) WHERE (a.id + p.id) % 3 = 0 CREATE (a)-[:HOLDS {n: (a.id * 5 + p.id) % 7}]->(p) RETURN 1",
        "MATCH (a:Reed), (p:Pond) WHERE a.id = p.id CREATE (a)-[:HOLDS {n: 1}]->(p) RETURN 1",
        "MATCH (p:Pond), (m:Moor) WHERE p.id % 3 = m.id OR p.id = m.id + 5 CREATE (p)-[:LIES_IN]->(m) RETURN 1",
    ] {
        run(&g, &names(q)).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    }
    g
}

/// `rows` with what each list in them holds put in one order. No clause orders what a `collect`
/// gathers: two roads that come to a group's rows from other ends give it in other orders. The
/// rows themselves, how often each value is in a list and every other value stay as they are.
fn lists_in_one_order(rows: &Rows) -> Rows {
    let put = |v: &Value| match v {
        Value::List(items) => {
            let mut items = items.as_ref().clone();
            items.sort_by_cached_key(|item| format!("{item:?}"));
            Value::List(items.into())
        }
        other => other.clone(),
    };
    rows.clone().map(|rows| rows.iter().map(|row| row.iter().map(put).collect()).collect())
}

/// What `q` answers, held to what it answers with the switch off, order and all, and to the
/// general plan's answer, a list as a set of what it holds; how many rows were dropped before a
/// last hop; and whether the stages' road took it.
fn asked(g: &Graph, case: &str, q: &str) -> (Rows, u64, bool) {
    g.set_columnar_scans(false);
    let general = run(g, q);
    g.set_columnar_scans(true);
    g.set_stage_conditions_early(false);
    let (off, trace) = engram_observe::with_trace(|| run(g, q));
    assert_eq!(lists_in_one_order(&off), lists_in_one_order(&general), "{case}: asked at the end, the rows are apart\n{q}");
    assert!(!trace.counters().contains_key(DROPPED), "{case}: asked early with the switch off");
    g.set_stage_conditions_early(true);
    let (on, trace) = engram_observe::with_trace(|| run(g, q));
    assert_eq!(on, off, "{case}: asked early, the rows are apart\n{q}");
    let counted = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
    (on, counted(DROPPED), STAGES.iter().any(|road| counted(road) > 0))
}

/// [`asked`] over both schemas.
fn both(case: &str, q: &str) -> (Rows, u64, bool) {
    let first = asked(&estate(str::to_string), case, q);
    let other = renamed(q);
    assert_ne!(other, q, "{case}: the premise, that the second schema has other names");
    assert_eq!(asked(&estate(renamed), case, &other), first, "{case}: the names decided");
    first
}

const FIRST: &str = "MATCH (a:Reed {id: 0})-[:NEAR]->(b:Reed) WITH DISTINCT b";
const CHAIN: &str = "MATCH (b)-[h:HOLDS]->(p:Pond)-[:LIES_IN]->(m:Moor)";
/// A DISTINCT RETURN is ordered by what its items are, not by their names: by a name the general plan orders it.
const PAGE: &str = "RETURN b.id AS i, p.id AS j, m.id AS k ORDER BY i, j, k LIMIT 90";

#[test]
fn a_condition_is_asked_before_the_hops_after_it() {
    for (case, q) in [
        ("on the relationship", format!("{FIRST} {CHAIN} WHERE h.n < 3 {PAGE}")),
        ("on the middle", format!("{FIRST} {CHAIN} WHERE p.name = 'p1' {PAGE}")),
        ("on the middle and the end", format!("{FIRST} {CHAIN} WHERE m.name = 'm0' AND p.name <> 'p2' {PAGE}")),
        ("on what was carried", format!("{FIRST} {CHAIN} WHERE b.id = 2 {PAGE}")),
        ("a map in the middle", format!("{FIRST} MATCH (b)-[:HOLDS]->(p:Pond {{name: 'p2'}})-[:LIES_IN]->(m:Moor) {PAGE}")),
        ("in a count", format!("{FIRST} {CHAIN} WHERE h.n < 3 AND m.name = 'm0' RETURN b.id AS i, count(p) AS n ORDER BY n DESC, i LIMIT 9")),
        ("in a collected list", format!("{FIRST} {CHAIN} WHERE h.n < 3 RETURN b.id AS i, collect(p.id) AS l ORDER BY i LIMIT 9")),
        ("each once", format!("{FIRST} {CHAIN} WHERE p.name = 'p1' RETURN DISTINCT m.id AS k ORDER BY m.id LIMIT 9")),
        (
            "in a stage between",
            format!(
                "{FIRST} {CHAIN} WHERE h.n < 3 WITH DISTINCT m MATCH (m)<-[:LIES_IN]-(q:Pond)<-[:HOLDS]-(c:Reed) \
                 WHERE q.name = 'p1' RETURN m.id AS i, q.id AS j, c.id AS k ORDER BY i, j, k LIMIT 90"
            ),
        ),
    ] {
        let (rows, dropped, stages) = both(case, &q);
        assert!(rows.is_ok_and(|r| !r.is_empty()), "{case}: the premise, that it finds rows");
        assert!(stages, "{case}: the premise, that the stages' road takes it\n{q}");
        assert!(dropped > 0, "{case}: every condition waited for the last hop\n{q}");
    }
}

#[test]
fn a_condition_that_reads_the_last_hop_is_asked_after_it() {
    for (case, q) in [
        ("on the end", format!("{FIRST} {CHAIN} WHERE m.name = 'm0' {PAGE}")),
        (
            "the end is not where it began",
            format!("{FIRST} MATCH (b)-[:HOLDS]->(p:Pond)<-[:HOLDS]-(c:Reed) WHERE b <> c RETURN b.id AS i, p.id AS j, c.id AS k ORDER BY i, j, k LIMIT 90"),
        ),
        ("one hop", format!("{FIRST} MATCH (b)-[h:HOLDS]->(p:Pond) WHERE h.n < 3 RETURN b.id AS i, p.id AS j, h.n AS k ORDER BY i, j, k LIMIT 90")),
        ("nothing asked", format!("{FIRST} {CHAIN} {PAGE}")),
    ] {
        let (_, dropped, _) = both(case, &q);
        assert_eq!(dropped, 0, "{case}: a condition was asked before what it reads was there\n{q}");
    }
}

/// A condition that is no condition for some row, a string for a WHERE: asked early or late, the
/// answer is the general plan's.
#[test]
fn a_condition_that_is_none_is_the_general_plans_to_judge() {
    for (case, q) in [
        ("of a string, on a row the end drops", format!("{FIRST} {CHAIN} WHERE m.name = 'none' AND p.name {PAGE}")),
        ("of a string", format!("{FIRST} {CHAIN} WHERE p.name {PAGE}")),
    ] {
        let _ = both(case, &q);
    }
}

/// One chain over as many stages as it has hops, the last a hop to a `Moor` whose `open` is
/// `open`, from a `Pond` whose `v` is `v`; either may be missing. `beside`: a second `Pond` and
/// `Moor` hang on its last `Reed`, of which every condition here is true.
fn chain_of_stages(v: &str, open: &str, beside: bool) -> Graph {
    let g = empty();
    let q = format!(
        "CREATE (:Reed {{id: 1}})-[:NEAR]->(:Reed {{id: 2}})-[:HOLDS]->(:Reed {{id: 3}})-[:HOLDS]->(:Pond {{id: 4{v}}})\
         -[:LIES_IN]->(:Moor {{id: 5{open}}}) RETURN 1"
    );
    run(&g, &q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    if beside {
        let q = "MATCH (b:Reed {id: 3}) CREATE (b)-[:HOLDS]->(:Pond {id: 6, v: [1, 2, 3]})-[:LIES_IN]->(:Moor {id: 7, open: true}) \
                 RETURN 1";
        run(&g, q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    }
    g
}

/// How many ponds `rows` are the answer of: one a row, or as many as they count.
fn ponds(rows: &[Vec<Value>], tail: &str) -> usize {
    if !tail.contains("count(") {
        return rows.len();
    }
    let counted = rows.iter().map(|row| match row.last() {
        Some(Value::Int(n)) => *n as usize,
        other => panic!("a count: {other:?}"),
    });
    counted.sum()
}

/// A NULL BESIDE AN ERROR IS THE ERROR, over two stages and over three, whichever is written
/// first and whatever ends the statement: `null AND <error>` raises. A false beside it is false,
/// and drops the row; a null beside a true drops it too. The stages' road answers those itself:
/// told by a row beside it that is answered with, for a page that no row is left for is the
/// general plan's whatever was asked.
#[test]
fn a_null_of_one_condition_does_not_hide_the_error_of_another() {
    let two = "MATCH (a:Reed {id: 2})-[:HOLDS]->(b:Reed) WITH DISTINCT b MATCH (b)-[:HOLDS]->(p:Pond)-[:LIES_IN]->(m:Moor)";
    let three = "MATCH (a:Reed {id: 1})-[:NEAR]->(c:Reed) WITH DISTINCT c MATCH (c)-[:HOLDS]->(b:Reed) WITH DISTINCT b \
                 MATCH (b)-[:HOLDS]->(p:Pond)-[:LIES_IN]->(m:Moor)";
    let tails = [
        "RETURN p.id AS i ORDER BY i LIMIT 50",
        "RETURN p.id AS i",
        "RETURN b.id AS i, count(*) AS n ORDER BY i LIMIT 50",
        "RETURN count(p) AS n",
        "RETURN DISTINCT p.id AS i ORDER BY p.id LIMIT 50",
    ];
    let (wrong, right) = (", v: 7", ", v: [1, 2, 3]");
    for (case, v, open, raises, found) in [
        ("an error beside a null", wrong, "", true, false),
        ("an error beside a true", wrong, ", open: true", true, false),
        ("an error beside a false", wrong, ", open: false", false, false),
        ("a true beside a null", right, "", false, false),
        ("both null", "", "", false, false),
        ("both true", right, ", open: true", false, true),
    ] {
        for (beside, stages, first) in [(false, "two", two), (false, "three", three), (true, "two", two), (true, "three", three)] {
            let g = chain_of_stages(v, open, beside);
            for asks in ["size(p.v) > 2 AND m.open = true", "m.open = true AND size(p.v) > 2"] {
                for tail in tails {
                    let q = format!("{first} WHERE {asks} {tail}");
                    let case = format!("{case}, {stages} stages");
                    let (rows, _, _) = asked(&g, &case, &q);
                    assert_eq!(rows.is_err(), raises, "{case}: a null decided over an error, or an error over a false\n{q}: {rows:?}");
                    let Ok(rows) = rows else { continue };
                    let want = usize::from(found) + usize::from(beside);
                    assert_eq!(ponds(&rows, tail), want, "{case}: a row that a condition is null or false for\n{q}: {rows:?}");
                    if beside && stages == "three" {
                        let (_, trace) = engram_observe::with_trace(|| run(&g, &q));
                        assert!(trace.counters().contains_key(CLAIMED), "{case}: left to the general plan for nothing\n{q}");
                    }
                }
            }
        }
    }
}

/// THREE STAGES OVER RANDOM GRAPHS, one condition that may raise beside one or two that are
/// null for some: the rows, or the error, are the general plan's.
#[test]
fn over_three_stages_the_rows_and_the_errors_are_the_general_plans() {
    let (mut answered, mut failed, mut taken) = (0usize, 0usize, 0usize);
    for seed in 0..60 {
        let mut r = Numbers(seed * 4_409 + 11);
        let g = empty();
        let mut nodes = Vec::new();
        for i in 0..12 {
            let mut props = BTreeMap::from([("id".to_string(), Value::Int(i))]);
            match r.below(12) {
                0 => drop(props.insert("v".to_string(), Value::Int(3))),
                1..=3 => {}
                n => drop(props.insert("v".to_string(), Value::Str("abcdefgh"[..n - 3].to_string()))),
            }
            if r.below(3) > 0 {
                props.insert("w".to_string(), Value::Int(r.below(3) as i64));
            }
            let label = r.of(&["Reed", "Reed", "Pond", "Moor"]).to_string();
            nodes.push(g.create_node(&[label], &props).expect("a node"));
        }
        for _ in 0..60 {
            let (a, b, ty) = (nodes[r.below(12)], nodes[r.below(12)], r.of(&["HOLDS", "NEAR", "LIES_IN"]));
            g.create_rel(a, ty, b, &BTreeMap::new()).expect("a relationship");
        }
        for _ in 0..8 {
            let carried = r.of(&["WITH DISTINCT", "WITH"]);
            let last = r.of(&["(c)-[:HOLDS]->(p)-[:LIES_IN]->(m)", "(c)-[:LIES_IN]->(p), (c)-[:HOLDS]->(m)"]);
            let mut asks = vec![
                r.of(&["size(p.v) > 2", "size(m.v) > 1", "toUpper(p.v) = 'ABC'", "10 / m.w > 4"]),
                r.of(&["m.w = 1", "p.w < 2", "NOT m.w IN [0, 2]", "p.v <> 'ab'", "m.w IN [1, null]"]),
            ];
            if r.below(2) == 0 {
                asks.push(r.of(&["c.w = 1", "p <> m", "p.w IS NOT NULL", "size(c.v) > 1"]));
            }
            let from = r.below(asks.len());
            asks.rotate_left(from);
            let tail = r.of(&[
                "RETURN c.id AS i, p.id AS j, m.id AS k ORDER BY i, j, k LIMIT 900",
                "RETURN c.id AS i, p.id AS j, m.id AS k ORDER BY i, j, k LIMIT 5",
                "RETURN m.id AS i, count(*) AS n ORDER BY i LIMIT 900",
            ]);
            let q = format!(
                "MATCH (a:Reed)-[:NEAR]->(b) {carried} b MATCH (b)-[:HOLDS]->(c) {carried} c MATCH {last} WHERE {} {tail}",
                asks.join(" AND ")
            );
            let (rows, _, stages) = asked(&g, &format!("graph {seed}"), &q);
            *(if rows.is_ok() { &mut answered } else { &mut failed }) += 1;
            taken += usize::from(stages);
        }
    }
    assert!(answered > 60 && failed > 30, "the premise: {answered} of 480 were answered and {failed} raised");
    assert!(taken > 300, "the premise: the stages' road took {taken} of 480");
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

/// Graphs with relationships side by side, to the node itself and both ways round, some values
/// missing; where the order asked for leaves rows equal, they come in the same order too.
#[test]
fn asked_early_the_rows_are_the_same_on_random_graphs() {
    let labels: [&[&str]; 4] = [&["Reed"], &["Pond"], &["Reed", "Pond"], &["Moor"]];
    let (mut early, mut taken) = (0u64, 0usize);
    // Of the statements with a condition that may fail: how many had rows for an answer, how many an error.
    let (mut answered, mut failed) = (0usize, 0usize);
    for seed in 0..40 {
        let mut r = Numbers(seed * 6_151 + 5);
        let g = empty();
        let mut nodes = Vec::new();
        for i in 0..14 {
            let mut props = BTreeMap::from([("id".to_string(), Value::Int(i))]);
            if r.below(5) > 0 {
                props.insert("v".to_string(), Value::Int(r.below(4) as i64));
            }
            let labels: Vec<String> = labels[r.below(4)].iter().map(ToString::to_string).collect();
            nodes.push(g.create_node(&labels, &props).expect("a node"));
        }
        for _ in 0..50 {
            let (a, b, ty) = (nodes[r.below(14)], nodes[r.below(14)], r.of(&["HOLDS", "NEAR", "LIES_IN"]));
            let mut props = BTreeMap::new();
            if r.below(4) > 0 {
                props.insert("n".to_string(), Value::Int(r.below(5) as i64));
            }
            g.create_rel(a, ty, b, &props).expect("a relationship");
        }
        for _ in 0..10 {
            let first = r.of(&[
                "MATCH (a:Reed)-[:NEAR]->(b:Reed) WITH DISTINCT b",
                "MATCH (a:Pond)-[:HOLDS]-(b:Reed) WITH b",
                "MATCH (a:Reed)-[:NEAR]->(b:Reed) WITH a, b",
            ]);
            let chain = r.of(&[
                "MATCH (b)-[h:HOLDS]->(p:Pond)-[:LIES_IN]->(m:Moor)",
                "MATCH (b)-[h:HOLDS]-(p)-[:HOLDS]-(m)",
                "MATCH (b)-[h:NEAR]->(p:Reed)<-[:NEAR]-(m:Reed)",
                "MATCH (b)-[h:HOLDS]->(p:Pond), (b)-[:NEAR]->(m)",
            ]);
            let one = r.of(&["h.n < 3", "p.v = 1", "p.v IS NULL", "b.v > 0", "NOT p.v IN [0, 2]"]);
            let two = r.of(&["m.v < 3", "h.n IS NOT NULL", "b <> m", "p.v >= 1", "m.v IS NOT NULL"]);
            // One in five may raise an error, for a row the other condition may refuse or be null for: of a
            // value of the wrong kind, of nought, of what is no list; or compares with nothing.
            let may_fail = r.below(5) == 0;
            let one = if may_fail {
                r.of(&["size(p.v) > 1", "toUpper(m.v) = 'A'", "10 / p.v > 4", "10 / m.v > 4", "p.v[0] = 1", "p.v > $none"])
            } else {
                one
            };
            let (one, two) = if r.below(2) == 0 { (one, two) } else { (two, one) };
            let tail = r.of(&[
                "RETURN b.id AS i, p.id AS j, m.id AS k ORDER BY i, j, k LIMIT 500",
                "RETURN b.id AS i, p.id AS j, m.id AS k ORDER BY i LIMIT 7",
                "RETURN m.id AS i, collect(p.id) AS l, count(*) AS n ORDER BY n DESC, i LIMIT 20",
                "RETURN DISTINCT p.id AS i, m.id AS j ORDER BY p.id, m.id LIMIT 500",
            ]);
            let q = format!("{first} {chain} WHERE {two} AND {one} {tail}");
            let (rows, dropped, stages) = asked(&g, &format!("graph {seed}"), &q);
            match (may_fail, rows.is_ok()) {
                (_, true) => answered += 1,
                (true, false) => failed += 1,
                (false, false) => panic!("graph {seed}: an error of conditions that cannot fail\n{q}: {rows:?}"),
            }
            early += dropped;
            taken += usize::from(stages);
        }
    }
    assert!(answered >= 320, "the premise: {answered} of 400 were answered by both roads, {failed} refused by both alike");
    assert!(failed >= 8, "the premise: {failed} of 400 were refused, by both roads with one error");
    assert!(taken > 200, "the premise: the stages' road took {taken} of 400");
    assert!(early > 300, "the premise: {early} rows were dropped early");
}
