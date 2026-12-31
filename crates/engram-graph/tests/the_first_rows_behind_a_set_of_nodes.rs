//! THE FIRST ROWS BEHIND A SET OF NODES in the order of a property of what the last hop reaches,
//! `MATCH .. (f)<--(m) WHERE m.day <= $d RETURN .. ORDER BY m.day DESC, .. LIMIT 20`: gathered a
//! part of the set at a time and each end read once, they are the rows the general plan gives, and
//! in the order the whole pattern's rows are cut in, equal ones too. Under one schema's names as
//! under another's. A shape near it is left to the road it had.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{AccessScope, Graph, Visibility, run_stmt, set_statement_read_race_hook_for_test, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Counts = BTreeMap<String, u64>;

const GATHERED: &str = "interp.pipeline first rows behind a set gathered";
const IN_PARTS: &str = "interp.pipeline first rows behind a set gathered a part at a time";
const READ_ONCE: &str = "interp.pipeline ends read once for their conditions and their order";
const RECORDS: &str = "graph.column entries gathered";

/// The rows as they are printed, for a NaN is no NaN's equal; or that it was refused.
fn answer(g: &Graph, src: &str) -> Result<Vec<String>, String> {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).map(|r| r.rows.iter().map(|row| format!("{row:?}")).collect()).map_err(|e| e.to_string())
}

fn run(g: &Graph, src: &str) {
    answer(g, src).unwrap_or_else(|e| panic!("run `{src}`: {e}"));
}

fn of(c: &Counts, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn new_graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

/// `src` by the gather, held to the road that makes every row first, in its order; and where its order leaves
/// nothing open, to the general plan. The rows and what was counted.
fn asked(g: &Graph, src: &str, is_total: bool, when: &str) -> (Result<Vec<String>, String>, Counts) {
    g.set_ordered_page_behind(false);
    let whole = answer(g, src);
    g.set_ordered_page_behind(true);
    let (rows, c) = engram_observe::with_counters(|| answer(g, src));
    assert_eq!(rows.is_err(), whole.is_err(), "{when}: refused by one road alone: `{src}`: {rows:?} and {whole:?}");
    if rows.is_ok() {
        assert_eq!(rows, whole, "{when}: not the rows, in their order, that are cut from all: `{src}`");
    }
    if is_total {
        g.set_columnar_scans(false);
        let general = answer(g, src);
        g.set_columnar_scans(true);
        assert_eq!(rows.is_err(), general.is_err(), "{when}: refused by one road alone: `{src}`: {rows:?} and {general:?}");
        if rows.is_ok() {
            assert_eq!(rows, general, "{when}: not the general plan's: `{src}`");
        }
    }
    (rows, c)
}

/// The names of one schema: of who writes, whom they know, how a note is theirs, and the note.
#[derive(Clone, Copy)]
struct Names {
    who: &'static str,
    knows: &'static str,
    by: &'static str,
    note: &'static str,
    day: &'static str,
}

const SCHEMAS: [Names; 2] = [
    Names { who: "Person", knows: "KNOWS", by: "HAS_CREATOR", note: "Message", day: "creationDate" },
    Names { who: "Sailor", knows: "BERTHS_BESIDE", by: "SCRAWLED_BY", note: "Entry", day: "tide" },
];

struct Draws(u64);

impl Draws {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) % n as u64) as usize
    }
}

/// A value of a note's day: few of them, of many kinds, or none.
fn a_day(d: &mut Draws) -> Option<Value> {
    let n = d.below(9) as i64;
    Some(match d.below(16) {
        0..=6 => Value::Int(n),
        7 | 8 => Value::Float(n as f64 + 0.5),
        9 => Value::Float([-0.0, 0.0, f64::NAN][d.below(3)]),
        10 => Value::Str(format!("day {n}").as_str().into()),
        11 => Value::Date(20_000 + n),
        12 => Value::Bool(n % 2 == 0),
        13 => Value::List(vec![Value::Int(n)].into()),
        _ => return None,
    })
}

/// People who know each other, twice and themselves among them, and notes with one writer, two or none, one
/// person's twice; a note under the notes' label, under another beside it, or under none.
fn drawn(seed: u64, of: Names) -> Graph {
    let (g, mut d) = (new_graph(), Draws(seed.wrapping_mul(7_919) + 1));
    let none = BTreeMap::new();
    let people: Vec<u64> = (0..2 + d.below(20) as i64)
        .map(|i| g.create_node(&[of.who.into()], &BTreeMap::from([("no".to_string(), Value::Int(i))])).expect("a person"))
        .collect();
    for _ in 0..people.len() * 2 {
        let (a, b) = (people[d.below(people.len())], people[d.below(people.len())]);
        g.create_rel(a, of.knows, b, &none).expect("knows");
    }
    for i in 0..d.below(120) as i64 {
        let mut p = BTreeMap::from([("no".to_string(), Value::Int(1_000 + i * 37 % 211))]);
        p.extend(a_day(&mut d).map(|day| (of.day.to_string(), day)));
        let labels = [vec![of.note], vec![of.note, "Kept"], vec!["Kept"], Vec::new()][d.below(6).saturating_sub(2)].clone();
        let labels: Vec<String> = labels.iter().map(|l| l.to_string()).collect();
        let note = g.create_node(&labels, &p).expect("a note");
        for _ in 0..[0, 1, 1, 1, 2][d.below(5)] {
            g.create_rel(note, of.by, people[d.below(people.len())], &none).expect("by");
        }
    }
    g
}

/// One statement drawn, and whether its order leaves nothing open. No column has the name of a node: `f.no AS f`
/// would have ORDER BY's `f.no` read the number, which is refused.
fn a_statement(d: &mut Draws, of: Names) -> (String, bool) {
    let Names { who, knows, by, note, day } = of;
    let start = ["{no: 1}", "{no: 0}", ""][d.below(3)];
    let first = [format!("(p:{who} {start})-[:{knows}]-(f:{who})"), format!("(p:{who} {start})-[:{knows}]->(f)"), format!("(f:{who} {start})")][d.below(3)].clone();
    let end = [format!("(m:{note})"), "(m)".to_string(), format!("(m:{note}:Kept)")][d.below(3)].clone();
    // By either type the last hop may go back to where the first came from, by another relationship; and one of no type
    // is no road's but the general plan's.
    let last = [format!("<-[:{by}]-"), format!("-[:{knows}|{by}]-"), format!("<-[b:{by}]-"), "--".to_string()][d.below(4)].clone();
    let conditions = [
        String::new(),
        format!("WHERE m.{day} <= 6"),
        format!("WHERE m.{day} < 6.5"),
        format!("WHERE m.{day} > 1 AND m.{day} <= 7"),
        format!("WHERE 5 >= m.{day}"),
        format!("WHERE m.{day} IS NOT NULL AND m.no > 1050"),
        format!("WHERE m.{day} >= 'day 3'"),
        "WHERE f.no > 2 AND m.no <> 1100".to_string(),
    ];
    let condition = &conditions[d.below(conditions.len())];
    let way = ["", " DESC"][d.below(2)];
    let key = [format!("m.{day}"), "d".to_string()][d.below(2)].clone();
    let is_total = d.below(2) == 0;
    let more = if is_total {
        [", m.no, f.no", ", f.no DESC, i", ", toInteger(m.no) DESC, f.no"][d.below(3)]
    } else {
        ["", ", f.no", ", coalesce(m.none, 0)"][d.below(3)]
    };
    let page = ["LIMIT 7", "LIMIT 1", "SKIP 3 LIMIT 5", "LIMIT 0", "LIMIT 500"][d.below(5)];
    (format!("MATCH {first}{last}{end} {condition} RETURN f.no AS whose, m.no AS i, m.{day} AS d ORDER BY {key}{way}{more} {page}"), is_total)
}

/// THE SAME ROWS over graphs and statements drawn, and by the same road whatever the names are.
#[test]
fn drawn_statements_are_answered_as_from_all_the_rows() {
    let (mut taken, mut by_either) = (0, 0);
    for seed in 0..60 {
        let graphs = SCHEMAS.map(|of| drawn(seed, of));
        for at in 0..16 {
            let one = SCHEMAS.iter().zip(&graphs).map(|(names, g)| {
                let (src, is_total) = a_statement(&mut Draws(seed * 100 + at + 1), *names);
                let (rows, c) = asked(g, &src, is_total, &format!("graph {seed}"));
                assert!(rows.is_ok(), "the premise: every statement drawn is answered: `{src}`: {rows:?}");
                (rows.ok(), [GATHERED, IN_PARTS, READ_ONCE].map(|k| of(&c, k)), src.contains('|'))
            });
            let one: Vec<_> = one.collect();
            assert_eq!(one[0], one[1], "the names of the schema decided: graph {seed}, statement {at}");
            taken += one[0].1[0];
            by_either += if one[0].2 { one[0].1[0] } else { 0 };
        }
    }
    assert!(taken > 300, "the premise: most are of the shape: {taken}");
    assert!(by_either > 100, "the premise: many by a hop that may go back: {by_either}");
}

/// MANY NODES, more than a part has: the page is of what stands behind all of them, and a tie of its first key is
/// broken by the second.
#[test]
fn a_set_of_many_nodes_is_gathered_a_part_at_a_time() {
    let g = new_graph();
    run(&g, "UNWIND range(1, 3000) AS i CREATE (:Sailor {no: i, watch: i % 7})");
    run(
        &g,
        "MATCH (s:Sailor) UNWIND range(0, 2) AS j WITH s, s.no * 3 + j AS e CREATE (s)-[:SIGNED]->(:Entry {no: e * 7919 % 10007, tide: e % 10})",
    );
    for (src, parts) in [
        ("MATCH (s:Sailor)-[:SIGNED]->(e:Entry) RETURN e.no AS no, e.tide AS tide ORDER BY tide DESC, no LIMIT 20", true),
        ("MATCH (s:Sailor)-[:SIGNED]->(e) WHERE e.tide < 7 RETURN s.no AS s, e.no AS no ORDER BY e.tide DESC, e.no SKIP 5 LIMIT 20", true),
        ("MATCH (s:Sailor)-[:SIGNED]->(e:Entry) WHERE s.watch = 3 AND e.no > 50 RETURN e.no AS no ORDER BY e.tide, e.no DESC LIMIT 20", false),
    ] {
        let (rows, c) = asked(&g, src, true, "three thousand sailors");
        assert_eq!(rows.expect("answered").len(), 20, "the premise: a full page: `{src}`");
        assert_eq!((of(&c, GATHERED), of(&c, IN_PARTS) > 0), (1, parts), "the road, and whether in parts: `{src}`");
    }
}

/// A LONG PAGE is not kept in its order row by row, which would move all behind each: fifty thousand of sixty
/// thousand, each better than all before it one way round, are sorted a page at a time.
#[test]
fn a_long_page_is_sorted_a_page_at_a_time() {
    const ENDS: u64 = 60_000;
    let g = new_graph();
    run(&g, "CREATE (:Sailor {no: 1})");
    run(&g, "MATCH (s:Sailor) UNWIND range(1, 60000) AS i CREATE (s)-[:SIGNED]->(:Entry {no: i, tide: 0 - i})");
    for way in ["DESC", ""] {
        let src = format!("MATCH (s:Sailor {{no: 1}})-[:SIGNED]->(e:Entry) RETURN e.no AS no ORDER BY e.tide {way}, no LIMIT 50000");
        let (rows, c) = asked(&g, &src, true, "a long page");
        assert_eq!(rows.expect("answered").len(), 50_000, "the premise: a full page");
        assert_eq!(of(&c, GATHERED), 1, "the premise: by the road");
        let sorted = of(&c, "interp.pipeline rows sorted for the first rows behind a set");
        assert!(sorted > 0 && sorted <= 4 * ENDS, "a long page was sorted again and again: {sorted} rows for {ENDS}: `{src}`");
    }
}

/// BESIDE A WRITER, who takes the newest entry from a sailor of the first part to one of a later part between
/// the two: it is on the page with the one, with the other, with both or with neither, as where the general plan
/// takes one source after another. The rest of the page is as it was, and in its order.
#[test]
fn an_entry_taken_from_one_part_to_another_gives_no_row_that_never_was() {
    let g = new_graph();
    run(&g, "UNWIND range(1, 3000) AS i CREATE (:Sailor {no: i})-[:SIGNED]->(:Entry {no: i, tide: CASE i WHEN 5 THEN 1000 ELSE i % 100 END})");
    let src = "MATCH (s:Sailor)-[:SIGNED]->(e) RETURN s.no AS sailor, e.no AS no ORDER BY e.tide DESC, e.no, s.no LIMIT 6";
    let moved = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let told = Arc::clone(&moved);
    // The first read of an end's record comes behind the first part's hop, and before the second's.
    set_statement_read_race_hook_for_test(Some(Box::new(move |g: &Graph| {
        std::thread::scope(|on| {
            on.spawn(|| run(g, "MATCH (a:Sailor {no: 5})-[r:SIGNED]->(e:Entry), (b:Sailor {no: 2500}) DELETE r CREATE (b)-[:SIGNED]->(e)"));
        });
        told.store(true, std::sync::atomic::Ordering::SeqCst);
    })));
    let (rows, c) = engram_observe::with_counters(|| answer(&g, src));
    set_statement_read_race_hook_for_test(None);
    assert!(moved.load(std::sync::atomic::Ordering::SeqCst), "the premise: it was taken while the page was gathered");
    assert!(of(&c, IN_PARTS) > 0, "the premise: in parts");
    let page = |with: &[i64]| -> Vec<String> {
        let others = (0..).map(|i| (99 + i * 100, 99 + i * 100));
        with.iter().map(|s| (*s, 5)).chain(others).take(6).map(|(s, e)| format!("{:?}", vec![Value::Int(s), Value::Int(e)])).collect()
    };
    let may_be = [page(&[5]), page(&[2500]), page(&[5, 2500]), page(&[])];
    let rows = rows.expect("answered");
    println!("beside the writer: {rows:?}");
    assert!(may_be.contains(&rows), "a page beside a writer holds what never was, or lacks what always was: {rows:?}");
    assert_eq!(answer(&g, src), Ok(page(&[2500])), "and once it is quiet, the entry where it is");
}

/// AN END IS READ ONCE, where its label's columns are not kept and are not worth it: four hundred of twenty
/// thousand, half of which pass; one in ten has no day, and is on no page of those before a day.
#[test]
fn an_end_is_read_once_for_its_condition_and_its_order() {
    const ENDS: u64 = 400;
    let g = new_graph();
    run(&g, "CREATE (:Sailor {no: 1})");
    run(
        &g,
        "UNWIND range(1, 20000) AS i CREATE (:Entry {no: i, tide: CASE WHEN i % 500 = 0 THEN null ELSE i * 7919 % 1000 END, more: 'x' + toString(i)})",
    );
    run(&g, "MATCH (s:Sailor), (e:Entry) WHERE e.no % 50 = 0 CREATE (s)-[:SIGNED]->(e)");
    let src = "MATCH (s:Sailor {no: 1})-[:SIGNED]->(e:Entry) WHERE e.tide < 500 RETURN e.no AS no, e.tide AS tide ORDER BY tide DESC, no LIMIT 10";
    let (rows, c) = asked(&g, src, true, "few of many");
    assert_eq!(rows.expect("answered").len(), 10, "the premise: a full page");
    let once = (of(&c, READ_ONCE), of(&c, RECORDS));
    assert_eq!(once, (1, ENDS), "the records of the ends were read more than once, or not by record: {c:?}");
    // From the other end, where nulls come last and none is let through.
    let least = src.replace("tide DESC", "tide").replace("LIMIT 10", "LIMIT 400");
    let (rows, _) = asked(&g, &least, true, "all that pass");
    assert!(rows.is_ok(), "all that pass: {rows:?}");
}

/// A PATTERN GOES OVER A RELATIONSHIP ONCE: back to where it came from only by another.
#[test]
fn the_last_hop_goes_over_no_relationship_twice() {
    let g = new_graph();
    run(&g, "CREATE (a:Sailor {no: 1})-[:BERTHS_BESIDE]->(b:Sailor {no: 2})-[:BERTHS_BESIDE]->(c:Sailor {no: 3}), (b)-[:SIGNED]->(:Entry {no: 4})");
    let src = "MATCH (a:Sailor {no: 1})-[:BERTHS_BESIDE|SIGNED]-(b)-[:BERTHS_BESIDE|SIGNED]-(m) RETURN b.no AS middle, m.no AS last ORDER BY m.no, b.no LIMIT 5";
    let (rows, c) = asked(&g, src, true, "one way back");
    assert_eq!(rows.expect("answered").len(), 2, "the premise: on to two others");
    assert_eq!(of(&c, GATHERED), 1, "the premise: by the road");
    run(&g, "MATCH (a:Sailor {no: 1}), (b:Sailor {no: 2}) CREATE (b)-[:BERTHS_BESIDE]->(a)");
    let (rows, _) = asked(&g, src, true, "two ways back");
    assert_eq!(rows.expect("answered").len(), 5, "the premise: back by the other, either way round");
}

/// A KEY THAT CAN'T BE TOLD of an end fails the statement, on the page or not.
#[test]
fn a_key_that_fails_for_an_end_off_the_page_fails_the_statement() {
    let g = new_graph();
    run(&g, "CREATE (s:Sailor {no: 1}) WITH s UNWIND range(1, 50) AS i CREATE (s)-[:SIGNED]->(:Entry {no: i, tide: i})");
    let src = "MATCH (s:Sailor {no: 1})-[:SIGNED]->(e:Entry) RETURN e.no AS no ORDER BY e.tide DESC, toInteger(e.no) LIMIT 3";
    let (rows, c) = asked(&g, src, true, "each has a number");
    assert!(rows.is_ok() && of(&c, GATHERED) == 1, "the premise: answered by the road");
    run(&g, "MATCH (e:Entry {tide: 1}) SET e.no = ['no number']");
    let (rows, _) = asked(&g, src, true, "the last of all has a list");
    assert!(rows.is_err(), "answered though a key of one end can't be told: {rows:?}");
}

/// SHAPES NEAR IT are left to the road they had.
#[test]
fn a_shape_near_it_is_not_taken() {
    let g = new_graph();
    run(&g, "UNWIND range(1, 40) AS i CREATE (:Sailor {no: i})");
    run(&g, "MATCH (a:Sailor), (b:Sailor) WHERE b.no = a.no % 40 + 1 OR b.no = a.no * 3 % 40 + 1 CREATE (a)-[:BERTHS_BESIDE {since: a.no}]->(b)");
    run(&g, "MATCH (s:Sailor) UNWIND range(1, 5) AS j CREATE (s)-[:SIGNED {hour: j}]->(:Entry {no: s.no * 10 + j, tide: s.no * j % 17})");
    let own = "MATCH (s:Sailor {no: 1})-[:BERTHS_BESIDE]-(f:Sailor)-[:SIGNED]->(e:Entry) RETURN f.no AS whose, e.no AS no ORDER BY e.tide DESC, e.no LIMIT 6";
    assert_eq!(of(&asked(&g, own, true, "its own shape").1, GATHERED), 1, "the premise: its own shape is taken");
    for (what, src) in [
        ("ordered by a source first", own.replace("e.tide DESC", "f.no")),
        ("ordered by what is reckoned of it", own.replace("e.tide DESC", "e.tide + 1 DESC")),
        ("each row once", own.replace("RETURN f.no AS whose, e.no AS no ORDER BY e.tide DESC, e.no", "RETURN DISTINCT f.no AS whose, e.no AS no ORDER BY whose, no")),
        ("counted", own.replace("e.no AS no ORDER BY e.tide DESC, e.no", "count(e) AS n ORDER BY n DESC, whose")),
        ("a condition on the relationship", own.replace("-[:SIGNED]->(e:Entry)", "-[r:SIGNED]->(e:Entry) WHERE r.hour > 2")),
        ("a condition over both", own.replace(" RETURN", " WHERE NOT (f)-[:RELIEVES]->(e) RETURN")),
        ("a walk of two lengths", own.replace("-[:SIGNED]->(e:Entry)", "-[:BERTHS_BESIDE*1..2]->(e:Sailor)")),
        (
            "closed upon its start",
            "MATCH (s:Sailor)-[:BERTHS_BESIDE]->(f:Sailor)-[:BERTHS_BESIDE]->(e:Sailor)-[:BERTHS_BESIDE]->(s) RETURN e.no AS no ORDER BY e.no LIMIT 6".to_string(),
        ),
        ("a page of all", own.replace(" LIMIT 6", "")),
    ] {
        let (rows, c) = asked(&g, &src, false, what);
        assert!(rows.is_ok(), "{what}: the premise: answered: {rows:?}");
        assert_eq!(of(&c, GATHERED), 0, "{what}: taken for the shape it is near: `{src}`");
    }
}

/// AN END HIDDEN FROM A READER takes no place on a page: the newest entry is hidden, and the page is of the next
/// ones and full, one hop away and two, the end labelled in the pattern and not.
#[test]
fn a_hidden_end_takes_no_place() {
    let g = new_graph();
    run(&g, "CREATE (:Sailor {no: 1})-[:BERTHS_BESIDE]->(s:Sailor {no: 2}) WITH s UNWIND range(1, 30) AS i CREATE (s)-[:SIGNED]->(:Entry {no: i, tide: i})");
    run(&g, "MATCH (e:Entry) WHERE e.no IN [30, 28] SET e:Sealed");
    let scope = Arc::new(AccessScope { labels: Visibility { only: None, hidden: ["Sealed".to_string()].into_iter().collect() }, ..AccessScope::default() });
    let numbers = |ns: [i64; 3]| -> Result<Vec<String>, String> { Ok(ns.map(|n| format!("{:?}", vec![Value::Int(n)])).to_vec()) };
    for (pattern, page) in [
        ("(:Sailor {no: 2})-[:SIGNED]->(e:Entry)", "e.tide DESC"),
        ("(:Sailor {no: 2})-[:SIGNED]->(e)", "e.tide DESC, e.no"),
        ("(:Sailor {no: 1})-[:BERTHS_BESIDE]-(s:Sailor)-[:SIGNED]->(e:Entry)", "e.tide DESC, e.no"),
        ("(:Sailor {no: 1})-[:BERTHS_BESIDE]-(s)-[:SIGNED]->(e)", "e.tide DESC"),
    ] {
        let src = format!("MATCH {pattern} RETURN e.no AS no ORDER BY {page} LIMIT 3");
        for on in [true, false] {
            g.set_ordered_page_behind(on);
            // Twice: the first may keep the columns the second is answered from.
            for _ in 0..2 {
                assert_eq!(answer(&g, &src), numbers([30, 29, 28]), "the premise: to one who may see all: `{src}`");
                let seen = with_access(Some(Arc::clone(&scope)), || answer(&g, &src));
                assert_eq!(seen, numbers([29, 27, 26]), "a hidden end took a place, or was shown: `{src}`");
            }
        }
    }
}
